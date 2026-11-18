# chatgpt-web-api

Biến **ChatGPT web (không cần đăng nhập)** thành một API tương thích OpenAI — không cần API key, không cần tài khoản.

```
POST http://127.0.0.1:8787/v1/chat/completions
```

---

## 1. Kết quả kiểm tra: "ChatGPT không cần đăng nhập vẫn dùng được" — đúng, nhưng có điều kiện

Mình đã kiểm tra trực tiếp (2026-11-17) cả hai hướng:

### a) Gọi thẳng HTTP vào backend ẩn — **KHÔNG được**

| Endpoint | Kết quả |
|---|---|
| `POST https://chatgpt.com/backend-anon/sentinel/chat-requirements` | `200` nhưng trả về `force_login: true`, `turnstile.required: true`, `proofofwork.required: true`, `so.required: true` (device collector) |
| `POST https://chatgpt.com/backend-anon/conversation` | `403` — `{"detail":"Unusual activity has been detected from your device. Try again later."}` |
| `GET https://chatgpt.com/backend-anon/models` | `401 Unauthorized` |

Nghĩa là: Cloudflare Turnstile + proof-of-work + device attestation chặn đứng việc replay protocol từ Node/curl. Không thể "giả lập request" thuần HTTP.

### b) Dùng trình duyệt thật — **ĐƯỢC**

Khi mở `chatgpt.com` bằng Chrome thật, trang tự chuyển sang app ẩn danh riêng:

```
https://chatgpt.com/unauth-mweb/          ← app "lightweight web" cho khách
```

Luồng thật của app này (bắt được qua CDP):

```
POST /unauth-mweb/sentinel/chat-requirements/prepare   -> { persona, prepare_token }
POST /unauth-mweb/conversation/prepare                 -> { conduit_token }
POST /unauth-mweb/sentinel/chat-requirements/finalize  -> { persona, token }
POST /unauth-mweb/conversation/updates?operationId=... -> NDJSON stream (token deltas)
```

Và câu trả lời nằm trong NDJSON, mỗi dòng:

```json
{"version":2,"type":"content","messageId":"...","revision":3,"status":"streaming",
 "dil":{"constants":{"0":"Fog is a thick blanket of tiny water droplets"}},
 "fallbackMarkdown":"Fog is a thick blanket of tiny water droplets"}
```

→ **Kết luận:** phải để trình duyệt thật làm phần "khó" (Cloudflare, sentinel, Turnstile), relay chỉ việc điều khiển nó và đọc kết quả. Đó chính là kiến trúc của project này.

---

## 2. Kiến trúc

Có **hai backend**, chọn bằng `config.backend`:

### `"node"` (mặc định) — thuần Node, không cần trình duyệt

```
Client (OpenAI SDK / curl / app)
        │  POST /v1/chat/completions
        ▼
   server.mjs ── HTTP + SSE, chuẩn hoá về format OpenAI
        │
        ▼
  lib/anon-relay.mjs ── toàn bộ chuỗi, không browser
        │
        ├── lib/chrome-h2.mjs   node:http2 với HTTP/2 fingerprint của Chrome
        ├── lib/sentinel-gen.mjs  tự sinh p + proof-of-work
        └── lib/turnstile-vm.mjs  sinh token attestation
        │
        ▼
   https://chatgpt.com/unauth-mweb/   (HTTP/2, không Chrome)
```

Chuỗi mỗi lượt:

```
bootstrap            → cookies, affinity, sessionId
conversation/prepare → conduit_token   (phát TRƯỚC, không await)
sentinel/prepare     → prepare_token, turnstile.dx, seed/difficulty
PoW                  → giải trong ~0-2ms
turnstile VM         → token attestation
sentinel/finalize    → chatRequirementsToken   ← hop quyết định
conversation/updates → NDJSON stream
```

**Vì sao cần `chrome-h2`:** chatgpt.com chặn hop `finalize` dựa trên **HTTP/2 fingerprint** của
kết nối đã mint token. `undici` gửi `2:0;4:262144|458753|0|a,m,p,s`; Chrome gửi
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`. `node:http2` với đúng settings + thứ tự
pseudo-header tái tạo chính xác fingerprint của Chrome, và token mint qua kết nối đó được chấp nhận.

### `"browser"` — đường dự phòng, drive Chrome thật

```
server.mjs → lib/chatgpt.mjs → CDP → Chrome thật → chatgpt.com/unauth-mweb/
                                   └── lib/page-hook.js tee() luồng NDJSON
```

**Điểm quan trọng:**

- **Zero dependency** — chỉ dùng `node:*`. Không Puppeteer, không Playwright, không npm install.
- Backend `node` không cần Chrome, không tốn 90 MB/tab.
- Backend `browser` khởi chạy Chrome bằng `--remote-debugging-port` trực tiếp, **không** qua automation framework → `navigator.webdriver === false`.
- Trích text theo nhiều shape (`markdown` → `fallbackMarkdown` → `dil.constants["0"]`) vì renderer đổi format giữa các lần build.

---

## 3. Cài đặt & chạy

```bash
# không cần npm install
node server.mjs
```

Hoặc trên Windows: chạy `start.bat`.

Lần đầu sẽ mở một cửa sổ Chrome riêng (profile `.chrome-profile/`), vào `chatgpt.com`. **Để cửa sổ đó mở** — đó là "worker" của API.

Kiểm tra:

```bash
curl http://127.0.0.1:8787/health
```

---

## 4. Dùng API

### Không streaming

```bash
curl http://127.0.0.1:8787/v1/chat/completions \
  -H "content-type: application/json" \
  -d '{"model":"chatgpt-web","messages":[{"role":"user","content":"Xin chào"}]}'
```

```json
{
  "id": "chatcmpl-...",
  "object": "chat.completion",
  "model": "chatgpt-web",
  "choices": [{ "index": 0, "message": { "role": "assistant", "content": "..." }, "finish_reason": "stop" }],
  "usage": { "prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 11 }
}
```

### Streaming (SSE, chuẩn OpenAI)

```bash
curl -N http://127.0.0.1:8787/v1/chat/completions \
  -H "content-type: application/json" \
  -d '{"model":"chatgpt-web","stream":true,"messages":[{"role":"user","content":"Đếm 1 đến 5"}]}'
```

### Với OpenAI SDK

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="sk-khong-can")

r = client.chat.completions.create(
    model="chatgpt-web",
    messages=[{"role": "user", "content": "Hello"}],
)
print(r.choices[0].message.content)
```

```javascript
import OpenAI from 'openai';

const client = new OpenAI({ baseURL: 'http://127.0.0.1:8787/v1', apiKey: 'sk-khong-can' });

const stream = await client.chat.completions.create({
  model: 'chatgpt-web',
  stream: true,
  messages: [{ role: 'user', content: 'Hello' }],
});
for await (const chunk of stream) process.stdout.write(chunk.choices[0]?.delta?.content ?? '');
```

### Endpoints

| Method | Path | Mô tả |
|---|---|---|
| GET | `/` | UI test nhanh (chat trong browser) |
| GET | `/health` | Trạng thái browser + queue |
| GET | `/v1/models` | Danh sách model giả lập |
| POST | `/v1/chat/completions` | Chuẩn OpenAI, hỗ trợ `stream` |
| POST | `/v1/completions` | Legacy completion |
| POST | `/admin/reset` | Mở cuộc hội thoại mới |

### Tham số mở rộng (ngoài chuẩn OpenAI)

| Field | Ý nghĩa |
|---|---|
| `keep_conversation: true` | Giữ nguyên cuộc hội thoại hiện tại thay vì mở chat mới mỗi request (mặc định: chat mới → stateless như OpenAI) |
| `timeout_ms` | Timeout riêng cho request đó |
| header `x-chatgpt-keep-conversation: 1` | Như trên, dạng header |

---

## 5. Cấu hình — `config.json`

```json
{
  "port": 8787,
  "host": "127.0.0.1",
  "apiKey": "",
  "chromePath": "",
  "chromePort": 9222,
  "userDataDir": "./.chrome-profile",
  "headless": false,
  "windowSize": "1280,900",
  "requestTimeoutMs": 180000,
  "defaultModel": "chatgpt-web"
}
```

| Khoá | Ghi chú |
|---|---|
| `apiKey` | Để trống = không cần auth. Đặt `"sk-abc"` → client phải gửi `Authorization: Bearer sk-abc` |
| `chromePath` | Để trống = tự tìm Chrome/Edge |
| `userDataDir` | Profile riêng, giữ cookie `__cf_bm` / `oai-did` giữa các lần chạy |
| `headless` | `true` chạy ẩn — **dễ bị Cloudflare chặn hơn**, khuyến nghị `false` |
| `requestTimeoutMs` | Timeout mặc định mỗi lượt |

---

## 6. Giới hạn đã biết

- **Tuần tự**: 1 tab = 1 worker, request xếp hàng qua `Queue`. Muốn song song thì chạy nhiều instance với `port`/`chromePort`/`userDataDir` khác nhau.
- **Rate limit của ChatGPT ẩn danh**: sau một số lượt sẽ hiện "usage limit"; relay ném lỗi `upstream_error` thay vì treo.
- **Không có system prompt thật**: web app không nhận system role, nên relay ghép transcript dạng `[System instruction]… [User]… [Assistant]`.
- **Không có logprobs / temperature / top_p**: web app không expose; các tham số này bị bỏ qua.
- **Text lấy từ stream markdown**, nên markdown (code block, list) được giữ nguyên; nếu renderer đổi shape hoàn toàn thì tự fallback sang DOM.
- **Chrome phải sống**: đóng cửa sổ Chrome = API chết. Khởi động lại `node server.mjs` để gắn lại.

---

## 7. Troubleshooting

| Triệu chứng | Xử lý |
|---|---|
| `browser-not-started` | Chrome chưa lên; xem log, kiểm tra `chromePath` |
| `send button unavailable: no-button` | UI ChatGPT đổi layout → cập nhật `psClickSend` trong `lib/chatgpt.mjs` |
| `timeout: no assistant answer` | Bị rate limit hoặc Cloudflare; mở cửa sổ Chrome xem trực tiếp |
| `chatgpt-web: usage limit` | Hết quota ẩn danh, đợi hoặc đổi IP |
| Trả về rỗng | `GET /health` xem `page.ready`; thử `POST /admin/reset` |

---

## 8. Backend `node` — không cần trình duyệt

Đặt `"backend": "node"` trong `config.json` (mặc định). Không cần Chrome, không cần profile.

```json
{ "backend": "node", "port": 8787 }
```

Đo được (máy này):

| | |
|---|---|
| **Độ ổn định** | **10/10 lượt liên tiếp, 0 retry, 0 lỗi** |
| Latency | min 3.4 s · p50 4.5 s · max 8.9 s |
| Non-stream qua API | 3.9–4.2 s/lượt |
| Stream qua API | 4 chunk ở 4 thời điểm khác nhau (6847 → 7249 ms) |
| Test suite | 4/4 PASS |
| Bootstrap | 0.5–0.9 s (một lần, sau đó tái dùng session HTTP/2) |

Chạy lại: `node test-stability.mjs 10`

### Thành phần

| File | Vai trò |
|---|---|
| `lib/chrome-h2.mjs` | `node:http2` với SETTINGS + pseudo-header order của Chrome; giữ session theo origin |
| `lib/sentinel-gen.mjs` | `p = "gAAAAAC" + base64(JSON)`, proof-of-work FNV-1a32 + murmur, hậu tố `~S` |
| `lib/turnstile-vm.mjs` | port VM 90 instruction sinh token attestation |
| `lib/anon-relay.mjs` | lớp `AnonRelay` — `bootstrap()`, `ask(prompt, {onDelta})`, `close()` |

### Retry & backoff

`ask()` phân loại lỗi rồi mới quyết định thử lại:

| Loại | Khi nào | Chờ |
|---|---|---|
| `rate_limit` | 429 | 4s → 8s → 16s … cap 60s |
| `transient` | 403 upstream, 502/503/504, ECONNRESET, timeout | 0.7s → 1.4s → 2.8s … cap 8s |
| `stale_session` | 409 | như `transient` |
| `fatal` | còn lại | không thử lại |

Mỗi lần chờ có **full jitter** (0.5×–1.0×) để nhiều client không đập cùng lúc. Trước khi thử lại,
relay đóng session HTTP/2 và bootstrap lại — cần thiết vì token là dùng-một-lần.

```js
await relay.ask('hello', {
  retries: 2,                       // mặc định 2
  onRetry: ({ attempt, kind, waitMs }) => console.log(attempt, kind, waitMs),
});
```

### Test

```bash
npm test                # API end-to-end (4 bước)
npm run test:backoff    # unit test phân loại lỗi + backoff (16 assert)
npm run test:stability 10   # N lượt liên tiếp, in latency
npm run test:relay      # 3 lượt qua lớp AnonRelay
node test-dashboard.mjs # dashboard + /api/* (8 check)
node test-upload.mjs    # upload ảnh + kiểm tra model thật sự thấy ảnh
node test-hybrid.mjs    # relay + finalize qua browser (3 lượt)
node bench.mjs 6        # benchmark đầy đủ
node bench-local.mjs    # microbenchmark, không cần mạng
```

**Trạng thái kiểm chứng gần nhất:** backoff 16/16 · API 4/4 · dashboard 8/8 ·
upload + vision (marker "Magenta") · hybrid 3/3.

### Giới hạn thật của backend `node`

- **Rate limit upstream**: ~1–6.4 req/s mỗi identity trước khi bị 429. Đây là nút thắt duy nhất còn lại.
- **`keep_conversation` chưa hỗ trợ** ở backend `node`: mỗi lượt mint prepare/finalize mới
  (token là dùng-một-lần, nên điều này là bắt buộc).

---

## 9. Hai cổng của upstream — đọc trước khi vận hành

Chi tiết đầy đủ trong **[research/OPERATIONS.md](research/OPERATIONS.md)**. Tóm tắt:

### Cổng 1: 403 "Unusual activity" — TLS ClientHello

Upstream từ chối token được mint qua TLS của Node (OpenSSL). Fix: `lib/tls-transport.mjs` dựng
tay ClientHello của Chrome (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`), **không cần browser**.
Template: `research/tls-template-chatgpt.json`.

Đo được: Node OpenSSL → 0/3 (3× 403); Chrome-TLS → **13/19, 0× 403**.

### Cổng 2: 429 — ngân sách lượt theo IP

Không phải HTTP 429. Từ chối nằm **trong stream NDJSON**. Burst ~22–25 lượt, khoá theo IP egress.

**Hình phạt cộng dồn theo số lần bị từ chối** — một lượt bị từ chối LÀ một vi phạm:

| Số lần từ chối | Im lặng | Kết quả |
|---|---|---|
| 61 | ~20 s | hồi |
| ~120 | 7 phút | **vẫn bị** |
| ~120 | 16 phút | hồi |

**Quy tắc:**
1. **Không bao giờ** thêm health check định kỳ hay retry chu kỳ cố định.
2. Gặp 429 → dừng hoàn toàn, chờ **15–20 phút**.
3. Breaker trong `lib/anon-relay.mjs` tự làm: 20s → 40 → 80 → 160 → 320 → 600s.
4. Pacing tối thiểu **8 giây/lượt** một identity.
5. Muốn nhanh hơn: **đổi IP egress** — cách duy nhất.

Server trả `HTTP 429` + `Retry-After` cho client.

---

## 9b. Khi relay bị 403 "Unusual activity" — và cách sửa

### Block nằm ở đâu

**Không phải IP, không phải cookie, không phải nội dung token.** Nó nằm ở **kết nối đã mint
`chatRequirementsToken`** — tức hop `sentinel/finalize`.

Bằng chứng đo được, cùng lúc cùng máy cùng IP:

| Client | Kết quả |
|---|---|
| Trình duyệt thật | ✅ trả lời bình thường |
| Relay thuần Node | ❌ 403 |
| Relay, mượn cookie trình duyệt | ❌ 403 |
| Relay, identity mới hoàn toàn | ❌ 403 |
| **Relay, `finalize` qua trình duyệt, `updates` từ Node** | ✅ **3/3** |

Nghĩa là: token do Node mint bị từ chối; token do trình duyệt mint được chấp nhận, và **lượt vẫn
chạy được từ Node**. Cái bị chặn là *danh tính của kết nối mint token*, không phải lượt.

### Cách sửa

Đẩy **đúng một** POST `finalize` (~350 ms) qua một page Chrome ấm, giữ mọi thứ còn lại trong Node:

```js
import { AnonRelay } from './lib/anon-relay.mjs';
import { BrowserFinalizer } from './lib/browser-finalize.mjs';

const fin = new BrowserFinalizer({ port: 9841, userDataDir: './.chrome-finalize' });
await fin.start();

const relay = new AnonRelay({ finalizeHook: fin.hook() });
await relay.bootstrap();
const r = await relay.ask('Xin chào');
```

Chi phí: ~350 ms browser mỗi lượt, page dùng lại được, không navigate lại, không giữ kết nối.
Phần stream (vài giây, phần lớn thời gian) vẫn chạy trong Node.

Bật trong `config.json`:

```json
{ "backend": "node", "finalizeVia": "browser", "finalizeChromePort": 9841 }
```

Chạy thử: `node test-hybrid.mjs` → 3/3.

### Vì sao đôi khi vẫn chạy được mà không cần fix

Hạn mức của đường anonymous API hồi dần. Trước khi bị đốt, relay thuần Node chạy **10/10**.
Sau nhiều giờ probe dồn dập, hạn mức cạn và mọi lượt bị 403. Khi đó dùng `finalizeHook`.

## 10. Upload ảnh

Upload **ảnh** hoạt động với tài khoản ẩn danh. File văn bản/PDF thì không — UI của app chặn
("The selected file is not a supported image"), nên relay chỉ hỗ trợ ảnh.

Ba bước, đã kiểm chứng với app thật:

```
1. POST /backend-anon/files          {file_name, file_size, use_case:"multimodal", ...}
                                     -> { status:"success", upload_url, file_id }
2. PUT  <upload_url>                 raw bytes + x-ms-blob-type: BlockBlob
                                     -> 201   (SAS hết hạn sau ~5 phút)
3. POST /backend-anon/files/process_upload_stream  {file_id, ...}
                                     -> NDJSON: started -> file_ready -> completed
```

Rồi đưa vào lượt qua `imageAttachments`:

```json
[{"fileId":"file-...","height":64,"mimeType":"image/png","name":"red.png","size":178,"width":64}]
```

Dùng qua API:

```js
import { AnonRelay } from './lib/anon-relay.mjs';
const relay = new AnonRelay();
await relay.bootstrap();
const att = await relay.uploadImage(pngBuffer, { name: 'red.png', mime: 'image/png', width: 64, height: 64 });
const r = await relay.ask('What colour is this image?', { attachments: [att] });
```

Giới hạn đo được: tối đa **512 MiB** (536.870.912 byte), 0 byte bị từ chối (`file_zero_bytes`),
tối đa **10** attachment mỗi lượt (composer chỉ cho 4).

## 11. Dashboard

Mở `http://127.0.0.1:8787/dashboard`.

| Endpoint | Trả về |
|---|---|
| `GET /api/stats` | uptime, backend, turns/ok/failed, successRate, latency {min,p50,p95,max}, errorsByStep, errorsByKind, retries, lastBackoffMs, queue, config |
| `GET /api/requests` | ring buffer 200 request gần nhất |
| `POST /api/test` | `{prompt}` → `{ok, text, ms}` |
| `POST /api/reset` | reset phiên |

Giao diện: thẻ thống kê, sparkline latency (canvas), bảng lỗi theo step/kind, bảng request gần đây
(cập nhật 2s), console test, panel cấu hình read-only. Không CDN, không framework, một file HTML.

**Bảo mật:** `apiKey` chỉ chặn `/v1/chat/completions`, `/v1/completions`, `/api/test`, `/api/reset`.
`/health`, `/v1/models`, `/`, `/dashboard`, `/api/stats`, `/api/requests` **mở hoàn toàn**. Đừng expose
ra internet mà không đặt `apiKey` và một reverse proxy có auth.

## 12. Cấu trúc file

```
server.mjs              HTTP API + SSE + UI test, chọn backend
config.json             cấu hình (backend: "node" | "browser")
lib/chrome-h2.mjs       node:http2 với HTTP/2 fingerprint của Chrome
lib/sentinel-gen.mjs    sinh p + proof-of-work
lib/turnstile-vm.mjs    VM sinh token attestation
lib/anon-relay.mjs      relay thuần Node (backend mặc định)
lib/browser-finalize.mjs mint token qua page Chrome khi Node bị throttle
lib/cdp.mjs             CDP client tối giản (backend browser)
lib/chatgpt.mjs         driver Chrome (backend browser)
lib/page-hook.js        inject vào page, tee luồng NDJSON
public/dashboard.html   dashboard quản lý (một file, zero-dep)
test.mjs                smoke test API (4 bước)
test-backoff.mjs        unit test phân loại lỗi + backoff (16 assert)
test-stability.mjs      N lượt liên tiếp, in latency
test-upload.mjs         upload ảnh + hỏi màu
test-dashboard.mjs      smoke test dashboard (8 check)
start.bat               chạy nhanh trên Windows
research/               toàn bộ nghiên cứu + bằng chứng
```
