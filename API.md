# API quản trị

Base: `https://DOMAIN/api/v1/<endpoint>`  (cũng chạy ở `/admin/api/<endpoint>`)
Header bắt buộc: `x-api-key: ak_...` (lấy ở tab Token trong admin)
Body: JSON (POST). Response luôn có `ok`.

| Endpoint | Method | Body | Mô tả |
|---|---|---|---|
| data | GET | - | Toàn bộ packs, keys, tokens, log |
| key/create | POST | pack, qty, days, prefix, maxDevices, note | Tạo key (trả `keys`) |
| key/info | POST/GET | key | Xem 1 key (GET dùng ?key=) |
| key/ban | POST | key | Ban key |
| key/unban | POST | key | Gỡ ban |
| key/delete | POST | key | Xoá key |
| key/resetuid | POST | key | Xoá UID đã gắn |
| key/extend | POST | key, days | Cộng thêm ngày |
| pack/save | POST | id (trống = tạo mới), name, days | Thêm/sửa pack |
| pack/delete | POST | id | Xoá pack |
| token/create | POST | name, packs[], maxDevices, requireUid | Tạo token app |
| token/update | POST | id, name, packs[], maxDevices, requireUid, active | Sửa token |
| token/delete | POST | id | Xoá token |
| apikey/regen | POST | - | Tạo lại API key |

## Ví dụ
```
curl -X POST https://DOMAIN/api/v1/key/create \
 -H "x-api-key: ak_xxx" -H "Content-Type: application/json" \
 -d '{"pack":"p30","qty":5,"prefix":"VIP","note":"khach A"}'
```

# API cho app/IPA (không cần x-api-key)
`POST /api/verify` body `{"token":"sk_...","key":"XXXX-XXXX-XXXX-XXXX","uid":"..."}`
Trả: ok, msg, pack, expires(ms), left(giây), ts, sig (HMAC-SHA256 của key|uid|expires|ts).

# Xuất tweak
`POST /api/v1/tweak/build` (x-api-key) body `{"tokenId","bundleId","name","pkgId","apiUrl"}` -> trả file zip project Theos.

# Thư mục key & nhập file
- `key/create` nhận thêm `folder` (tên thư mục).
- `POST /api/v1/key/import` body `{"text":"KEY1\nKEY2,KEY3","pack":"p30","folder":"Đợt 1","days":"","maxDevices":0,"note":""}` -> `{added,dup,bad,total}` (tối đa 5000 key/lần, tự viết hoa, bỏ trùng, key 4-64 ký tự A-Z 0-9 . _ -).
- `POST /api/v1/key/move` body `{"keys":["..."],"folder":"Tên mới"}` chuyển key sang thư mục khác.

# Dylib trực tiếp
- `POST /api/v1/tweak/upload` body `{"b64":"<dylib base64>"}` tải dylib gốc (build từ project zip).
- `POST /api/v1/tweak/dylib` body `{"tokenId","apiUrl"}` -> trả file KeyGate.dylib đã vá token + URL.

# Xuất .deb
`POST /api/v1/tweak/deb` body `{"tokenId","bundleId","name","pkgId","apiUrl","rootless":false}` -> file .deb (cần đã tải dylib gốc).
