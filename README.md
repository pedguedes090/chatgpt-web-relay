# chatgpt-web-relay

Relay **ChatGPT web ẩn danh** → **API tương thích OpenAI**. Không browser, không API key, không tài khoản.

```bash
curl -X POST https://web--relay--565psgvwmpxj.code.run/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"chatgpt-web","messages":[{"role":"user","content":"Xin chào"}]}'
```

> Bản tham chiếu đang chạy: **0.2 vCPU / 512 MB**, 3 egress WARP, ~3 giây/lượt, 100% thành công.

---

## Kiến trúc

```
client ──HTTP──▶ server.mjs (OpenAI API + dashboard)
                    │
                    ├─ egress pool: 1 AnonRelay / 1 egress IP (breaker + cookie riêng)
                    │     ├─ direct
                    │     └─ socks5://127.0.0.1:1081..N  → wireproxy → WARP → IP khác
                    │
                    └─ lib/anon-relay.mjs — 1 lượt = 4 hop
                          1. GET /                     → cookie + affinity + sessionId
                          2. conversation/prepare       (gửi trước, không chờ)
                          3. sentinel/…/prepare          → p, PoW seed
                          4. sentinel/…/finalize         → mint token  ⚠ CỔNG TLS
                          5. conversation/updates        → NDJSON stream
```

### Cổng 403: vân tay TLS của hop mint

Cloudflare từ chối mint token nếu ClientHello không phải Chrome. Vì vậy hop `finalize` chạy trên **TLS 1.3 tự dựng** (`lib/tls-transport.mjs`) phát lại đúng ClientHello của Chrome:

- JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`
- key share `X25519MLKEM768` (group 4588) — cần **Node ≥ 24** (`crypto 'ml-kem-768'`)
- HTTP/2 fingerprint Chrome (settings + window + pseudo-header order)
- xử lý **HelloRetryRequest** đầy đủ theo RFC 8446 §4.4.1 nếu edge yêu cầu nhóm khác

Các hop còn lại đi HTTP/2 thường (qua tunnel nếu có).

---

## API

| Endpoint | Mô tả |
|---|---|
| `POST /v1/chat/completions` | OpenAI-compatible; hỗ trợ `stream: true` (SSE) |
| `GET /health` | trạng thái + số egress sẵn sàng |
| `GET /api/stats` | turns, ok/failed, p50/p95, lỗi theo bước |
| `GET /api/requests` | 200 request gần nhất |
| `GET /dashboard` | dashboard HTML |
| `POST /api/test` | `{prompt}` → chạy 1 lượt, trả lỗi thật |

Tuỳ chọn: `keep_conversation: true` trong body để giữ mạch hội thoại; ảnh qua `image_url` data-URL.

---

## Deploy (Docker, không cần TUN)

```bash
docker build -f deploy/Dockerfile -t relay .
docker run -p 8787:8787 -e N_EGRESS=3 relay
```

`deploy/entrypoint.sh` → `deploy/supervisor.cjs` (PID1, không bao giờ chết) → `deploy/provision.cjs` (dựng tunnel) + `node server.mjs`.

- `N_EGRESS=3`: số tunnel WARP. Profile ưu tiên lấy từ `deploy/warp-profiles/` (Cloudflare **chặn đăng ký WARP từ IP datacenter** — phải đăng ký từ IP nhà rồi commit).
- `ENDPOINTS=162.159.192.1,162.159.192.2,…`: mỗi endpoint = một colo = một egress IP.
- `EGRESS_LIST=socks5://…,socks5://…`: bỏ qua provision, dùng proxy có sẵn.
- `/debug` (port 9002): log của process con — dùng khi container restart liên tục.

Chi tiết: [deploy/northflank.md](deploy/northflank.md).

---

## Vận hành: ngân sách lượt

Mỗi IP có quota ẩn ~22–25 lượt, và **lượt bị từ chối cũng bị tính**. Vì vậy:

- `turnSpacingMs=8000` — tối thiểu 8s giữa hai lượt **trên cùng một egress IP**.
- Breaker mở 20s → nhân đôi tới 600s khi gặp `429`; 403 "unusual activity" là lớp backoff khác.
- **Không probe định kỳ.** Health check chỉ đọc `/health` (không tạo lượt).
- Gặp 429 liên tục = IP đang bị phạt → tăng egress, đừng giảm pacing.

Số đo (1 máy, 3 egress):

| Chế độ | Kết quả |
|---|---|
| 1 lượt khi rảnh | ~3s |
| Bền bỉ (pacing 8s × 3 egress) | ~0.37 lượt/s |
| Burst ngắn | ~2.3–3 lượt/s |
| RAM / CPU | ~200 MB / ~60% của 0.2 vCPU lúc burst |

---

## Cấu trúc

```
server.mjs                 API + egress pool + metrics + dashboard
lib/anon-relay.mjs         1 lượt: 5 hop, breaker, backoff, keep_conversation, upload
lib/tls-transport.mjs      TLS 1.3 tự dựng (Chrome JA4) + HelloRetryRequest
lib/chrome-h2.mjs          pool HTTP/2 (scope relay/shared, refcount)
lib/socks5.mjs             SOCKS5 client (WARP + wireproxy)
lib/dil-render.mjs         render DIL widget payloads -> markdown (answers are widgets)
lib/sentinel-gen.mjs       p + proof-of-work
lib/turnstile-vm.mjs       VM attestation (so/turnstile)
deploy/                    Dockerfile, supervisor, provision, WARP profiles
public/dashboard.html      dashboard tự chứa
```

## Bảo mật

Repo **không chứa** token/credential. `deploy/warp-profiles/` chứa private key của các tài khoản WARP miễn phí dùng cho egress — coi như bí mật của deployment, không tái sử dụng ở nơi khác.