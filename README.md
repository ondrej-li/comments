# comments — Generic Signed Comments Service for Static Hugo Blogs

Self-hosted, multi-site comments backend in Go + SQLite designed for static Hugo
sites (`ai.ondralinek.cz`, `kcna.ondralinek.cz`, `go.ondralinek.cz`, etc.).

## How it works

1. **Per-blog EC P-256 keys:** Each blog owns an ECDSA P-256 keypair. The
   private key stays on the build machine (never in git); the server holds only
   the public key.
2. **Build-time signed token:** Right before `hugo`, `comments-sign` signs a
   fresh build token (`v=1`, `site`, `iat`, `nonce`) into `data/comments_token.json`
   so Hugo embeds it in rendered post HTML.
3. **Dynamic per-request browser signatures:** On every `GET` (loading comments)
   and `POST` (submitting a comment), `comments.js` uses native Web Crypto
   (`crypto.subtle`) to compute a fresh timestamped HMAC-SHA256 signature with a
   random nonce over the request, verified and rate-limited by `comments-server`.
4. **Silent HTTP 200 drops on `POST`:** Invalid signatures, unknown sites,
   honeypot hits, malformed fields, and throttled `POST` requests are silently
   dropped with `HTTP 200 OK` (`{"status":"ok"}`) so bots get zero feedback.
5. **24-hour signed email magic links:** Valid submissions are stored as
   `pending` in SQLite (storing only a SHA-256 hash of the email, never raw
   email addresses) and trigger an email containing a server ECDSA-signed magic
   link valid for 24 hours. Clicking it atomically publishes the comment.

## Binaries

- `cmd/comments-server` — HTTP API + SQLite store + rate limiter + SMTP sender
- `cmd/comments-sign` — pre-build CLI writing `data/comments_token.json` for Hugo
- `cmd/comments-keygen` — generates EC P-256 keypairs (`0600` private / `0644` public)

## Build & test

```sh
make test
make vet
make build
```

## Deployment & onboarding

See [deploy/DEPLOY_HANDOFF.md](deploy/DEPLOY_HANDOFF.md) for the full VPS
deployment runbook and multi-blog onboarding steps, and `integration/hugo/` for
the reusable Hugo partial and Web Crypto client.
