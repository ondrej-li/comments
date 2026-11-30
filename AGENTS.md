# AGENTS.md — comments

Canonical instructions for coding agents working on `ondrej-li/comments`
(`https://comments.ondralinek.cz`).

## Overview

Pure-Go (Go 1.24, `CGO_ENABLED=0`) + SQLite (`modernc.org/sqlite`) multi-blog
comments service. Shared by static Hugo blogs under `ondralinek.cz`.

## Build & test

```sh
make test   # GOTOOLCHAIN=local go test -race -count=1 ./...
make vet    # GOTOOLCHAIN=local go vet ./...
make build  # CGO_ENABLED=0 binaries -> bin/
```

## Security invariants (do not weaken)

1. **Never commit private keys, `sites.toml`, or `*.db` files.**
2. **`POST /v1/comments` must ALWAYS return `HTTP 200 OK`** (`{"status":"ok"}`)
   regardless of signature validity, honeypot state, or rate limiting.
3. **Never persist plaintext commenter email addresses** in SQLite or logs;
   store only `SHA-256(lowercase(email))` for rate limiting.
4. **Magic links must remain strictly single-use and valid for at most 24 hours**,
   verified via the server's ECDSA P-256 key.
5. **`GET /v1/verify` and `GET /v1/moderate` must always send `Referrer-Policy: no-referrer`** and a
   strict CSP without `unsafe-inline`.
6. **Zero tools in moderation:** `internal/moderator` must never expose tools or
   execute commands from comment text, and must always fail closed to `escalated`.
7. **Loopback-only internal export:** `GET /internal/export` must reject non-loopback
   or proxied requests and remain blocked in nginx (`location ^~ /internal/ { return 404; }`).
8. **Keep `GOTOOLCHAIN=local` compatible with Debian's Go 1.24.x** so the VPS
   build never requires downloading a newer Go toolchain.
