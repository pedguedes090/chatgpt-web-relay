# Deploy Northflank — 0.2 vCPU / 512 MB, nhiều egress WARP, KHÔNG browser

## Kiến trúc trong container

```
  wireproxy xN (userspace WireGuard, ~15-20 MB mỗi con, KHÔNG cần TUN)
     |\
     | +-- socks 127.0.0.1:1081  --\  account WARP #1, endpoint 162.159.192.1 (colo A)
     +---- socks 127.0.0.1:1082  ---|  account WARP #2, endpoint 162.159.192.2 (colo B)
     +---- socks 127.0.0.1:1083  ---/  account WARP #3, endpoint 162.159.192.3 (colo C)
     |
  node server.mjs - egress pool: 1 relay mỗi egress, round-robin, breaker TỪNG egress
```

Mỗi tunnel = 1 account WARP riêng (wgcf register) + endpoint khác nhau => egress IP khác nhau.
Mỗi relay ghớ 1 egress suốt đời — identity (cookie + IP) nhất quán.

## Số đo thật (không phải ước tính)

| | đã đo |
|---|---|
| Node relay RSS | 70 MB base, +32 KB/relay, không rò rỉ sau 5000 lượt fixture |
| CPU mỗi lượt | 10-22 ms |
| wireproxy mỗi instance | ~15-20 MB |
| Throughput mỗi egress | 1.4-1.7 lượt/s (100% thành công với pacing 8s) |
| ClientHello qua tunnel | JA4 = Chrome chính xác; GET / 200; lượt hoàn chỉnh 3/3 qua WARP |

## Bảng kích thước (0.2 vCPU = 200 ms CPU/s)

| N egress | RAM | req/s | CPU dùng |
|---|---|---|---|
| 2 | ~140 MB | ~2.8 | ~35% |
| 3 | ~165 MB | ~4.2 | ~50% |
| 4 | ~185 MB | ~5.5 | ~65% (khuyến nghị) |
| 6 | ~230 MB | ~8 | ~95% (giới hạn CPU!) |

CPU là gioi hạn cứng: >6 egress cần nâng CPU, không phải RAM.

## Deploy trên Northflank

1. Push repo (có `deploy/Dockerfile` + `deploy/entrypoint.sh`).
2. Tạo Service -> Build from Git -> Dockerfile path: `deploy/Dockerfile`.
3. Plan: 0.2 vCPU / 512 MB.
4. Env: `N_EGRESS=4` (hoặc 3 nếu RAM chặt), `ENDPOINTS=162.159.192.1,162.159.192.2,162.159.192.4,162.159.192.7` (tuỳ chọn).
5. Mount 1 volume tại `/data` (persistent) để giữ các account WARP qua các lần restart.
6. Public port 8787.
7. Xác nhận: `GET /health` — `page` hiển thị `n/n egresses ready`.

## Vận hành

- Endpoint nào không lên được (mạng chặn UDP tới colo đó): relay tự bỏ qua vì breaker mở riêng cho egress đó.
- Muốn thêm egress: tăng `N_EGRESS`, không cần đăng ký tay.
- `GET /api/stats` hiển thị tổng hợp; dashboard: `/dashboard`.
- Nếu Cloudflare đổi ClientHello (nâng Chrome major): bắt lại template bằng
  `node research/probe-tls-gate.mjs capture chatgpt.com` trên máy có Chrome, thay file
  `research/tls-template-chatgpt.json`, rebuild image.