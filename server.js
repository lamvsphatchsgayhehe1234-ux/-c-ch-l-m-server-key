// SERVER KEY - Node 18+ | chạy: ADMIN_PASS=matkhau node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||3000, ADMIN_PASS=process.env.ADMIN_PASS||'admin123', APP_NAME=process.env.APP_NAME||'KeyServer', DB=path.resolve(process.env.DB_FILE||path.join(__dirname,'db.json'));
let db={secret:crypto.randomBytes(32).toString('hex'),
 packs:[{id:'p1',name:'Gói 1 ngày',days:1},{id:'p7',name:'Gói 7 ngày',days:7},{id:'p30',name:'Gói 30 ngày',days:30},{id:'pvip',name:'VIP vĩnh viễn',days:0}],
 keys:[],tokens:[],log:[]};
if(fs.existsSync(DB)) db=Object.assign(db,JSON.parse(fs.readFileSync(DB)));
const save=()=>fs.writeFileSync(DB,JSON.stringify(db,null,1));

const hex=n=>crypto.randomBytes(n).toString('hex').toUpperCase();
const genKey=()=>[hex(2),hex(2),hex(2),hex(2)].join('-');
if(!db.apiKey){db.apiKey='ak_'+crypto.randomBytes(20).toString('hex');save()}
// ---- zip store (không nén) ----
const CT=(()=>{const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc32=b=>{let c=0xFFFFFFFF;for(const x of b)c=CT[(c^x)&255]^(c>>>8);return (c^0xFFFFFFFF)>>>0};
function zipBuild(files){const loc=[],cen=[];let off=0;
 for(const f of files){const n=Buffer.from(f.name),d=Buffer.from(f.data),c=crc32(d);
  const h=Buffer.alloc(30);h.writeUInt32LE(0x04034b50,0);h.writeUInt16LE(20,4);h.writeUInt16LE(0x0800,6);h.writeUInt32LE(c,14);h.writeUInt32LE(d.length,18);h.writeUInt32LE(d.length,22);h.writeUInt16LE(n.length,26);
  loc.push(h,n,d);
  const e=Buffer.alloc(46);e.writeUInt32LE(0x02014b50,0);e.writeUInt16LE(20,4);e.writeUInt16LE(20,6);e.writeUInt16LE(0x0800,8);e.writeUInt32LE(c,16);e.writeUInt32LE(d.length,20);e.writeUInt32LE(d.length,24);e.writeUInt16LE(n.length,28);e.writeUInt32LE(off,42);
  cen.push(e,n);off+=30+n.length+d.length}
 const cb=Buffer.concat(cen),end=Buffer.alloc(22);end.writeUInt32LE(0x06054b50,0);end.writeUInt16LE(files.length,8);end.writeUInt16LE(files.length,10);end.writeUInt32LE(cb.length,12);end.writeUInt32LE(off,16);
 return Buffer.concat([...loc,cb,end])}
function walk(d,base=''){let o=[];for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name),r=base?base+'/'+e.name:e.name;e.isDirectory()?o=o.concat(walk(p,r)):o.push({name:r,data:fs.readFileSync(p,'utf8')})}return o}
// ---- deb builder (ar + tar.gz, không cần dpkg) ----
const zlib=require('zlib');
function tarEnt(name,data,type){const h=Buffer.alloc(512);h.write(name,0,100);h.write(type==='5'?'0000755\0':'0000644\0',100);h.write('0000000\0',108);h.write('0000000\0',116);
 h.write(data.length.toString(8).padStart(11,'0')+'\0',124);h.write(Math.floor(Date.now()/1000).toString(8).padStart(11,'0')+'\0',136);h.write('        ',148);h.write(type,156);h.write('ustar\0',257);h.write('00',263);h.write('root',265);h.write('root',297);
 let sum=0;for(const x of h)sum+=x;h.write(sum.toString(8).padStart(6,'0')+'\0 ',148);
 return Buffer.concat([h,data,Buffer.alloc((512-data.length%512)%512)])}
const tarGz=ents=>zlib.gzipSync(Buffer.concat([...ents.map(e=>tarEnt(e.n,e.d||Buffer.alloc(0),e.d?'0':'5')),Buffer.alloc(1024)]));
function arBuild(files){const p=[Buffer.from('!<arch>\n')];for(const f of files){const h=Buffer.alloc(60,' ');h.write(f.name,0);h.write('0',16);h.write('0',28);h.write('0',34);h.write('100644',40);h.write(String(f.data.length),48);h.write('`\n',58);p.push(h,f.data);if(f.data.length%2)p.push(Buffer.from('\n'))}return Buffer.concat(p)}
const sessions=new Set(), hits={}, DAY=864e5;
const log=(t)=>{db.log.unshift({t:Date.now(),m:t});db.log=db.log.slice(0,200)};
const sign=s=>crypto.createHmac('sha256',db.secret).update(s).digest('hex');

function body(req,lim){return new Promise(r=>{let b='';req.on('data',c=>{b+=c;if(b.length>(lim||1e5))req.destroy()});req.on('end',()=>{try{r(JSON.parse(b||'{}'))}catch{r({})}})})}
function send(res,code,obj){res.writeHead(code,{'Content-Type':'application/json','Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'*'});res.end(JSON.stringify(obj))}
const status=k=>k.banned?'banned':(k.expiresAt&&k.expiresAt<Date.now()?'expired':(k.activatedAt?'active':'unused'));

http.createServer(async(req,res)=>{
 const url=req.url.split('?')[0];
 if(req.method==='OPTIONS')return send(res,200,{});
 if(url==='/'||url==='/admin'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,'admin.html'),'utf8').split('KeyServer').join(APP_NAME))}

 // ===== API CHO IPA / APP =====  POST /api/verify {token,key,uid}
 if(url==='/api/verify'&&req.method==='POST'){
  const ip=req.socket.remoteAddress,now=Date.now();
  hits[ip]=(hits[ip]||[]).filter(t=>now-t<6e4);hits[ip].push(now);
  if(hits[ip].length>30)return send(res,429,{ok:false,msg:'Quá nhiều request'});
  const {token,key,uid}=await body(req);
  const tk=db.tokens.find(t=>t.token===token&&t.active);
  if(!tk)return send(res,401,{ok:false,msg:'Token API không hợp lệ'});
  const k=db.keys.find(x=>x.key===key);
  if(!k)return send(res,404,{ok:false,msg:'Key không tồn tại'});
  if(tk.packs.length&&!tk.packs.includes(k.pack))return send(res,403,{ok:false,msg:'Key không thuộc app này'});
  if(k.banned)return send(res,403,{ok:false,msg:'Key đã bị ban'});
  if(tk.requireUid&&!uid)return send(res,400,{ok:false,msg:'Thiếu UID'});
  if(!k.activatedAt){k.activatedAt=now;k.expiresAt=k.days?now+k.days*DAY:0}
  if(k.expiresAt&&k.expiresAt<now)return send(res,403,{ok:false,msg:'Key đã hết hạn'});
  if(uid&&!k.uids.includes(uid)){
   const max=k.maxDevices||tk.maxDevices||1;
   if(k.uids.length>=max)return send(res,403,{ok:false,msg:'Key đã dùng tối đa '+max+' thiết bị'});
   k.uids.push(uid);
  }
  k.lastUsed=now;k.lastToken=tk.name;save();log('Verify OK '+k.key+' @'+tk.name);
  const exp=k.expiresAt||0,ts=Math.floor(now/1000);
  return send(res,200,{ok:true,msg:'OK',pack:k.pack,expires:exp,left:exp?Math.max(0,Math.floor((exp-now)/1000)):-1,ts,sig:sign(key+'|'+(uid||'')+'|'+exp+'|'+ts)});
 }

 // ===== ADMIN =====
 if(url==='/admin/login'&&req.method==='POST'){
  const {password}=await body(req);
  if(password!==ADMIN_PASS)return send(res,401,{ok:false});
  const s=hex(24);sessions.add(s);return send(res,200,{ok:true,session:s});
 }
 let u=url;if(u.startsWith('/api/v1/'))u='/admin/api/'+u.slice(8);
 if(u.startsWith('/admin/api/')){
  if(!(sessions.has(req.headers['x-session'])||(db.apiKey&&req.headers['x-api-key']===db.apiKey)))return send(res,401,{ok:false,msg:'Sai session hoặc x-api-key'});
  const act=u.slice(11),b=req.method==='POST'?await body(req,u.endsWith('tweak/upload')?6e6:1e5):{};
  const BASE=path.join(__dirname,'prebuilt','KeyGate.dylib'),MK=Buffer.from('@@KGCFG@@'),CAP=631;
  const findMk=buf=>{const at=[];let i=-1;while((i=buf.indexOf(MK,i+1))>=0)at.push(i);return at};
  if(act==='tweak/upload'){
   const buf=Buffer.from(String(b.b64||''),'base64');
   if(buf.length<1000||buf.length>5e6)return send(res,400,{ok:false,msg:'File không hợp lệ'});
   const at=findMk(buf);
   if(at.length!==1)return send(res,400,{ok:false,msg:'Không phải dylib KeyGate build từ project này (marker tìm thấy '+at.length+' lần, cần 1)'});
   if(at[0]+9+CAP>buf.length)return send(res,400,{ok:false,msg:'Vùng cấu hình bị cắt, build lại dylib'});
   fs.mkdirSync(path.dirname(BASE),{recursive:true});fs.writeFileSync(BASE,buf);log('Tải dylib gốc lên ('+buf.length+' byte)');
   return send(res,200,{ok:true});
  }
  if(act==='tweak/dylib'){
   const tk=db.tokens.find(x=>x.id===b.tokenId),api=String(b.apiUrl||'');
   if(!tk)return send(res,400,{ok:false,msg:'Chọn token'});
   if(!/^https:\/\/[A-Za-z0-9.\-:]+\/[A-Za-z0-9_\/\-]*$/.test(api))return send(res,400,{ok:false,msg:'API URL phải là HTTPS'});
   if(!fs.existsSync(BASE))return send(res,400,{ok:false,msg:'Chưa có dylib gốc: build 1 lần bằng project zip rồi tải lên'});
   const buf=Buffer.from(fs.readFileSync(BASE)),at=findMk(buf);
   if(at.length!==1)return send(res,500,{ok:false,msg:'Dylib gốc hỏng'});
   const js=Buffer.from(JSON.stringify({api,token:tk.token}));
   if(js.length>CAP-1)return send(res,400,{ok:false,msg:'URL quá dài'});
   buf.fill(0,at[0]+9,at[0]+9+CAP);js.copy(buf,at[0]+9);
   log('Xuất dylib token '+tk.name);
   res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="KeyGate.dylib"'});return res.end(buf);
  }
  if(act==='tweak/deb'){
   const tk=db.tokens.find(x=>x.id===b.tokenId),bid=String(b.bundleId||''),pkg=String(b.pkgId||''),nm=String(b.name||'KeyGate'),api=String(b.apiUrl||''),rl=!!b.rootless;
   if(!tk)return send(res,400,{ok:false,msg:'Chọn token'});
   if(!/^[A-Za-z0-9.\-]{3,100}$/.test(bid))return send(res,400,{ok:false,msg:'Bundle ID không hợp lệ'});
   if(!/^[a-z0-9.\-]{3,100}$/.test(pkg))return send(res,400,{ok:false,msg:'Package ID chỉ gồm chữ thường, số, . -'});
   if(!/^[A-Za-z0-9 _\-]{1,40}$/.test(nm))return send(res,400,{ok:false,msg:'Tên không hợp lệ'});
   if(!/^https:\/\/[A-Za-z0-9.\-:]+\/[A-Za-z0-9_\/\-]*$/.test(api))return send(res,400,{ok:false,msg:'API URL phải là HTTPS'});
   if(!fs.existsSync(BASE))return send(res,400,{ok:false,msg:'Chưa có dylib gốc: build 1 lần bằng KeyGate-base.zip rồi tải lên'});
   const buf=Buffer.from(fs.readFileSync(BASE)),at=findMk(buf);
   if(at.length!==1)return send(res,500,{ok:false,msg:'Dylib gốc hỏng'});
   const js=Buffer.from(JSON.stringify({api,token:tk.token}));buf.fill(0,at[0]+9,at[0]+9+CAP);js.copy(buf,at[0]+9);
   const pre=rl?'./var/jb':'.',dd=pre+'/Library/MobileSubstrate/DynamicLibraries';
   const plist=Buffer.from('{ Filter = { Bundles = ( "'+bid+'" ); }; }\n');
   const dirs=(rl?['./','./var/','./var/jb/']:['./']).concat([pre+'/Library/',pre+'/Library/MobileSubstrate/',dd+'/']);
   const data=tarGz(dirs.map(n=>({n})).concat([{n:dd+'/KeyGate.dylib',d:buf},{n:dd+'/KeyGate.plist',d:plist}]));
   const ctl=Buffer.from('Package: '+pkg+'\nName: '+nm+'\nVersion: 1.0.0\nArchitecture: '+(rl?'iphoneos-arm64':'iphoneos-arm')+'\nDescription: Man nhap key kich hoat (server key)\nMaintainer: '+nm+'\nAuthor: '+nm+'\nSection: Tweaks\nDepends: mobilesubstrate\nInstalled-Size: '+Math.ceil(buf.length/1024)+'\n');
   const deb=arBuild([{name:'debian-binary',data:Buffer.from('2.0\n')},{name:'control.tar.gz',data:tarGz([{n:'./'},{n:'./control',d:ctl}])},{name:'data.tar.gz',data:data}]);
   log('Xuất deb '+pkg+' ('+(rl?'rootless':'rootful')+') cho '+bid);
   res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="'+pkg+'_1.0.0.deb"'});return res.end(deb);
  }
  if(act==='tweak/build'){
   const tk=db.tokens.find(x=>x.id===b.tokenId);
   const bid=String(b.bundleId||''),pkg=String(b.pkgId||''),nm=String(b.name||'KeyGate'),api=String(b.apiUrl||'');
   if(!tk)return send(res,400,{ok:false,msg:'Chọn token'});
   if(!/^[A-Za-z0-9.\-]{3,100}$/.test(bid))return send(res,400,{ok:false,msg:'Bundle ID không hợp lệ'});
   if(!/^[a-z0-9.\-]{3,100}$/.test(pkg))return send(res,400,{ok:false,msg:'Package ID chỉ gồm chữ thường, số, . -'});
   if(!/^[A-Za-z0-9 _\-]{1,40}$/.test(nm))return send(res,400,{ok:false,msg:'Tên không hợp lệ'});
   if(!/^https:\/\/[A-Za-z0-9.\-:]+\/[A-Za-z0-9_\/\-]*$/.test(api))return send(res,400,{ok:false,msg:'API URL phải là HTTPS, vd https://domain.com/api/verify'});
   const files=walk(path.join(__dirname,'tweak_template')).map(f=>({name:'KeyGateTweak/'+f.name,data:f.data.split('{{CFG}}').join(JSON.stringify(JSON.stringify({api,token:tk.token})).slice(1,-1)).split('{{BUNDLE}}').join(bid).split('{{PKG}}').join(pkg).split('{{NAME}}').join(nm)}));
   log('Xuất tweak cho '+bid+' (token '+tk.name+')');
   res.writeHead(200,{'Content-Type':'application/zip','Content-Disposition':'attachment; filename="KeyGateTweak.zip"'});return res.end(zipBuild(files));
  }
  if(act==='apikey/regen'){db.apiKey='ak_'+crypto.randomBytes(20).toString('hex');save();return send(res,200,{ok:true,apiKey:db.apiKey})}
  if(act==='key/info'){const kk=db.keys.find(x=>x.key===(b.key||new URL(req.url,'http://x').searchParams.get('key')));return kk?send(res,200,{ok:true,key:Object.assign({},kk,{status:status(kk)})}):send(res,404,{ok:false,msg:'Không có key'})}
  if(act==='data')return send(res,200,{ok:true,hasBase:fs.existsSync(path.join(__dirname,'prebuilt','KeyGate.dylib')),apiKey:db.apiKey,packs:db.packs,tokens:db.tokens,log:db.log.slice(0,40),
   keys:db.keys.map(k=>Object.assign({},k,{status:status(k)})).reverse()});
  if(act==='pack/save'){
   const p=db.packs.find(x=>x.id===b.id);
   if(p){p.name=b.name;p.days=+b.days||0}else db.packs.push({id:'p'+hex(3).toLowerCase(),name:b.name,days:+b.days||0});
   save();return send(res,200,{ok:true});
  }
  if(act==='pack/delete'){db.packs=db.packs.filter(p=>p.id!==b.id);save();return send(res,200,{ok:true})}
  if(act==='key/create'){
   const p=db.packs.find(x=>x.id===b.pack);if(!p)return send(res,400,{ok:false,msg:'Chọn pack'});
   const n=Math.min(Math.max(+b.qty||1,1),500),out=[];
   for(let i=0;i<n;i++){
    const k={key:(b.prefix?b.prefix.toUpperCase()+'-':'')+genKey(),pack:p.id,days:b.days!==''&&b.days!=null?+b.days:p.days,
     createdAt:Date.now(),activatedAt:null,expiresAt:0,banned:false,uids:[],maxDevices:+b.maxDevices||0,note:b.note||'',folder:String(b.folder||'').slice(0,40)};
    db.keys.push(k);out.push(k.key);
   }
   save();log('Tạo '+n+' key ('+p.name+')');return send(res,200,{ok:true,keys:out});
  }
  if(act==='key/import'){
   const p=db.packs.find(x=>x.id===b.pack);if(!p)return send(res,400,{ok:false,msg:'Chọn pack'});
   const list=[...new Set(String(b.text||'').split(/[\s,;]+/).map(x=>x.trim().toUpperCase()).filter(Boolean))].slice(0,5000);
   const have=new Set(db.keys.map(x=>x.key));let added=0,dup=0,bad=0;
   for(const key of list){
    if(!/^[A-Z0-9._\-]{4,64}$/.test(key)){bad++;continue}
    if(have.has(key)){dup++;continue}
    db.keys.push({key,pack:p.id,days:b.days!==''&&b.days!=null?+b.days:p.days,createdAt:Date.now(),activatedAt:null,expiresAt:0,banned:false,uids:[],maxDevices:+b.maxDevices||0,note:b.note||'',folder:String(b.folder||'').slice(0,40)});
    have.add(key);added++;
   }
   save();log('Nhập file: '+added+' key vào thư mục "'+(b.folder||'-')+'"');
   return send(res,200,{ok:true,added,dup,bad,total:list.length});
  }
  if(act==='key/move'){const ks=new Set(b.keys||[]);db.keys.forEach(x=>{if(ks.has(x.key))x.folder=String(b.folder||'').slice(0,40)});save();return send(res,200,{ok:true})}
  const k=db.keys.find(x=>x.key===b.key);
  if(act==='key/ban'&&k){k.banned=true;save();log('Ban '+k.key);return send(res,200,{ok:true})}
  if(act==='key/unban'&&k){k.banned=false;save();return send(res,200,{ok:true})}
  if(act==='key/delete'){db.keys=db.keys.filter(x=>x.key!==b.key);save();log('Xoá '+b.key);return send(res,200,{ok:true})}
  if(act==='key/resetuid'&&k){k.uids=[];save();return send(res,200,{ok:true})}
  if(act==='key/extend'&&k){const d=+b.days||0;k.expiresAt=Math.max(k.expiresAt||Date.now(),Date.now())+d*DAY;if(!k.activatedAt)k.days+=d;save();return send(res,200,{ok:true})}
  if(act==='token/create'){
   db.tokens.push({id:hex(3),name:b.name||'App',token:'sk_'+hex(20).toLowerCase(),packs:b.packs||[],maxDevices:+b.maxDevices||1,requireUid:!!b.requireUid,active:true,createdAt:Date.now()});
   save();return send(res,200,{ok:true});
  }
  if(act==='token/update'){const t=db.tokens.find(x=>x.id===b.id);if(t){Object.assign(t,{name:b.name,packs:b.packs||[],maxDevices:+b.maxDevices||1,requireUid:!!b.requireUid,active:!!b.active});save()}return send(res,200,{ok:true})}
  if(act==='token/delete'){db.tokens=db.tokens.filter(t=>t.id!==b.id);save();return send(res,200,{ok:true})}
  return send(res,404,{ok:false});
 }
 send(res,404,{ok:false});
}).listen(PORT,()=>console.log('Server key chạy: http://localhost:'+PORT+'  | admin pass: '+ADMIN_PASS));
