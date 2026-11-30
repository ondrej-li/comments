# comments — Generic Signed Comments Service for Static Hugo Blogs

Self-hosted, multi-site comments backend in Go + SQLite designed for static Hugo
blogs (`ai.ondralinek.cz`, `kcna.ondralinek.cz`, `go.ondralinek.cz`, etc.) with
automated zero-tool LLM abuse moderation and **static build-time HTML embedding**.

## Lifecycle

1. **Per-blog EC P-256 keys:** Each blog holds a build-time ECDSA P-256 private
   key (never in git); `comments-server` holds only the public key.
2. **Signed submissions (`POST /v1/comments`):** Browser signs each submission
   with a fresh Web Crypto HMAC-SHA256 (timestamp + nonce + SHA-256 body hash)
   keyed by the blog's ECDSA build token. Invalid, honeypot, or throttled `POST`
   requests are silently dropped while **always returning `HTTP 200 OK`**.
3. **Styled 24h email verification (`GET /v1/verify`):** Valid submissions save
   a `pending` row (storing only `SHA-256(email)`) and send a `multipart/alternative`
   (plain text + light/dark themed HTML) verification email. Clicking the link
   within 24 h marks the comment `verified`.
4. **Zero-tool LLM moderation (`comments-moderate`):** Runs every 2 minutes with
   zero tools, randomized untrusted-data boundaries, URL pre-filtering, and
   fail-closed escalation to the blog owner (signed 7-day Approve / Reject /
   Hide links via `GET /v1/moderate`).
5. **Static embedding (`comments-export`):** At Hugo build time, published
   comments are exported from loopback `/internal/export` into
   `data/comments_published.json` and baked statically into the HTML—no dynamic
   `GET` requests, instant render, works without JS.

## Binaries

- `cmd/comments-server` — HTTP API (`POST /v1/comments`, `GET /v1/verify`, `GET /v1/moderate`, loopback `GET /internal/export`)
- `cmd/comments-moderate` — zero-tool DeepSeek moderation worker (`systemd` timer)
- `cmd/comments-export` — exports published comments for Hugo static rendering
- `cmd/comments-sign` — mints fresh per-build ECDSA P-256 token for Hugo
- `cmd/comments-keygen` — generates EC P-256 keypairs

See [deploy/DEPLOY_HANDOFF.md](deploy/DEPLOY_HANDOFF.md) for full VPS deployment
and multi-blog onboarding.
