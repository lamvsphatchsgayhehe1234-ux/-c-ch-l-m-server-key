SERVER KEY FULL (admin web + API quan tri + API cho app)
Chay: ADMIN_PASS=matkhau node server.js   (PORT, APP_NAME, DB_FILE tuy chon)
Admin: mo trang chu. API quan tri: xem API.md. Nen dat sau HTTPS, backup db.json.

TAB "Tweak" trong admin: chon token + bundle id app cua ban -> xuat project Theos (.zip) da dien san token/URL.
Upload len GitHub, Actions > Run workflow -> tai .deb va KeyGate.dylib. (Thu muc tweak_template/ la mau, khong xoa.)

XUAT DYLIB TRUC TIEP (tab Tweak):
1 lan duy nhat: xuat project zip -> GitHub Actions build -> lay KeyGate.dylib -> tai len muc "Dylib goc".
Tu do chon token + URL -> bam "Xuat KeyGate.dylib" la co file gan san token, khong can build lai.
Inject vao IPA cua ban bang Esign/Sideloadly (se ky lai). Dylib goc luu o prebuilt/KeyGate.dylib.

XUAT .DEB (tab Tweak): chon token, Bundle ID, Package ID, API URL, kieu rootful/rootless -> "Xuat .deb".
.deb duoc lap ngay tren server tu dylib goc (da va token+URL). Chi cai tren may jailbreak.
