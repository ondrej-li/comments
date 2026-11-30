# Deployment Handoff — `comments.ondralinek.cz` & `ai.ondralinek.cz`

This document is a self-contained runbook for the **`deploy` account agent** to
bring up the shared Go/SQLite comments service (`ondrej-li/comments`) and enable
EC-signed build tokens on `ai.ondralinek.cz` (and any future Hugo blog).

## Architecture summary

- **Service:** `comments-server` (pure Go + SQLite via `modernc.org/sqlite`, zero CGO)
  listening on `127.0.0.1:8091`, exposed at `https://comments.ondralinek.cz/`.
- **Database:** `/var/lib/comments/comments.db` (SQLite WAL mode, owned by `comments:comments`).
- **Cryptography:**
  - Each blog has an **EC P-256** keypair in `/etc/comments/keys/<site>.ec.{key,pub}.pem`.
  - The **private key** (`0600`, owned by `deploy:deploy`) is used *only* at Hugo build time by `/usr/local/bin/comments-sign` to generate `data/comments_token.json` (gitignored, deleted right after Hugo finishes).
  - The **public key** (`0644`) is loaded by `comments-server` from `/etc/comments/sites.toml`.
  - The server has its own **EC P-256 magic-link key** (`/etc/comments/keys/magic.ec.key.pem`, `0600`, owned by `comments:comments`) to sign 24-hour email verification links.
  - On each article load and comment submission, the browser dynamically computes a fresh HMAC-SHA256 signature (`X-Comments-Timestamp`, `X-Comments-Nonce`, `X-Comments-Signature`) keyed by the EC-signed build token.
  - `POST /v1/comments` always responds `HTTP 200 OK` (`{"status":"ok"}`); invalid signatures, honeypot hits, bad payloads, or throttled requests are silently dropped without writing to SQLite or sending mail.
  - Valid submissions store a `pending` row (with only a SHA-256 hash of the email — no plaintext email persisted) and email a 24-hour signed magic link to the commenter. Clicking `/v1/verify?token=...` atomically publishes the comment.

---

## Step 1 — DNS

Add DNS records for `comments.ondralinek.cz` (same VPS as `ai.ondralinek.cz`):

| Type | Name | Value |
|---|---|---|
| `A` | `comments.ondralinek.cz` | `2.31.33.21` |
| `AAAA` | `comments.ondralinek.cz` | `2a01:4f8:c016:e828::1` |

Verify propagation before Step 6 (`dig +short A comments.ondralinek.cz`).

---

## Step 2 — Build & install binaries

```sh
git clone https://github.com/ondrej-li/comments.git ~/comments
cd ~/comments
GOTOOLCHAIN=local go test -count=1 ./...
mkdir -p bin
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-server ./cmd/comments-server
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-sign   ./cmd/comments-sign
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-keygen ./cmd/comments-keygen

sudo install -m 0755 -o root -g root bin/comments-server /usr/local/bin/comments-server
sudo install -m 0755 -o root -g root bin/comments-sign   /usr/local/bin/comments-sign
sudo install -m 0755 -o root -g root bin/comments-keygen /usr/local/bin/comments-keygen
sudo install -m 0755 -o root -g root deploy/scripts/hugo-build-with-comments.sh /usr/local/bin/hugo-build-with-comments
```

*(Note: if `go` is not installed on the `deploy` account's PATH, `/usr/bin/go` is Go 1.24.4 on this box and `Makefile` sets `CGO_ENABLED=0 GOTOOLCHAIN=local`.)*

---

## Step 3 — Create service user, directories, and EC P-256 keys

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin comments || true
sudo install -d -o root -g root -m 0755 /etc/comments /etc/comments/keys /var/www/comments

# 1. Server magic-link EC P-256 keypair (readable ONLY by `comments` user)
sudo /usr/local/bin/comments-keygen -name magic -out /etc/comments/keys
sudo chown comments:comments /etc/comments/keys/magic.ec.key.pem
sudo chmod 0600 /etc/comments/keys/magic.ec.key.pem
sudo chmod 0644 /etc/comments/keys/magic.ec.pub.pem

# 2. Per-blog EC P-256 keypair for `ai` (private key readable ONLY by `deploy` user!)
sudo /usr/local/bin/comments-keygen -name ai -out /etc/comments/keys
sudo chown deploy:deploy /etc/comments/keys/ai.ec.key.pem
sudo chmod 0600 /etc/comments/keys/ai.ec.key.pem
sudo chmod 0644 /etc/comments/keys/ai.ec.pub.pem
```

**Security invariant:** `comments` must NOT be able to read `ai.ec.key.pem`, and `deploy` does not need to read `magic.ec.key.pem`.

---

## Step 4 — Configure `/etc/comments/sites.toml` and verify local Postfix mail

```sh
sudo install -m 0640 -o root -g comments ~/comments/deploy/sites.example.toml /etc/comments/sites.toml
```

Check local Postfix policy for sending from `comments@ondralinek.cz` over `127.0.0.1:25`:
- If Postfix allows unauthenticated localhost (`mynetworks = 127.0.0.0/8 [::1]/128`) with `From: comments@ondralinek.cz` and signs outbound mail via Rspamd DKIM, no extra SMTP auth is needed.
- Ensure `comments@ondralinek.cz` either exists as an alias to `admin@ondralinek.cz` (or `me@ondralinek.cz`) in `/etc/postfix/virtual` so bounces/replies do not fail SPF/DMARC/sender checks — or set `smtp.from = "me@ondralinek.cz"` in `/etc/comments/sites.toml`.
- **The EHLO name must be a fully-qualified domain name.** This box runs Postfix with
  `smtpd_helo_restrictions = reject_non_fqdn_helo_hostname, reject_invalid_helo_hostname`, and it
  applies that at `RCPT TO`. A Go SMTP client says `EHLO localhost` unless told otherwise, and
  Postfix answers `504 5.5.2 <localhost>: Helo command rejected: need fully-qualified hostname` —
  the comment then never gets its verification email and the failure is silent (the POST still
  returns 200 by design). `comments-server` sends the domain of `[smtp] from` (`ondralinek.cz`)
  unless `[smtp] helo` says otherwise. Verify with a real submission before declaring Step 4 done:

  ```sh
  python3 - <<'PY'
  import smtplib
  for name in ("ondralinek.cz", "localhost"):
      s = smtplib.SMTP("127.0.0.1", 25, timeout=10, local_hostname=name)
      s.ehlo()
      s.mail("comments@ondralinek.cz")
      try:
          code, text = s.rcpt("admin@ondralinek.cz")
          print(name, "RCPT", code, text.decode())
      except smtplib.SMTPRecipientsRefused as refused:
          code, text = list(refused.recipients.values())[0]
          print(name, "RCPT refused", code, text.decode())
      s.rset()
      s.quit()
  PY
  # ondralinek.cz    RCPT 250 2.1.5 Ok
  # localhost        RCPT refused 504 5.5.2 <localhost>: Helo command rejected: need fully-qualified hostname
  ```

---

## Step 5 — Install and start the systemd service

```sh
sudo install -m 0644 -o root -g root ~/comments/deploy/systemd/comments.service /etc/systemd/system/comments.service
sudo systemctl daemon-reload
sudo systemctl enable --now comments.service
sudo systemctl status comments.service --no-pager
curl -fsS http://127.0.0.1:8091/healthz
# Expected: {"status":"ok"}
```

---

## Step 6 — Install nginx vhost + TLS for `comments.ondralinek.cz`, and update `ai` CSP

```sh
# 1. Bootstrap HTTP vhost for ACME
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments-headers.conf /etc/nginx/snippets/comments-headers.conf
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments-http.conf /etc/nginx/sites-available/comments
sudo ln -sfn /etc/nginx/sites-available/comments /etc/nginx/sites-enabled/comments
sudo nginx -t && sudo systemctl reload nginx

# 2. Issue TLS certificate via webroot
sudo certbot certonly --webroot -w /var/www/comments -d comments.ondralinek.cz

# 3. Switch to HTTPS vhost
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments.conf /etc/nginx/sites-available/comments
sudo nginx -t && sudo systemctl reload nginx

# 4. Update ai.ondralinek.cz CSP headers (adds https://comments.ondralinek.cz to connect-src & form-action)
sudo install -m 0644 -o root -g root ~/ai/deploy/nginx/ai-headers.conf /etc/nginx/snippets/ai-headers.conf
sudo nginx -t && sudo systemctl reload nginx
```

Verify externally:

```sh
curl -fsS https://comments.ondralinek.cz/healthz
curl -sSI https://ai.ondralinek.cz/ | grep -i content-security-policy
```

---

## Step 7 — Update `site-deploy` for `ai` so every Hugo build mints a fresh EC token

In `vps/deploy/sites.toml` (and installed `/etc/site-deploy/sites.toml`), change `[site.ai]` from `build = "hugo"` to `build = "cmd"`:

```toml
[site.ai]
repo = "https://github.com/ondrej-li/ai.git"
branch = "main"
checkout = "/home/deploy/ai"
build = "cmd"
command = ["/usr/local/bin/hugo-build-with-comments", "ai", "/etc/comments/keys/ai.ec.key.pem"]
source = "public"
webroot = "/var/www/ai"
url = "https://ai.ondralinek.cz"
# Optional: rebuild daily to rotate the EC build token automatically
# max_age = 86400
```

Apply and trigger a deploy:

```sh
cd ~/vps && sudo ./deploy/install.sh
sudo systemctl start site-deploy.service
site-status --site ai
```

Confirm the live article HTML now includes `data-comments-token="..."`:

```sh
curl -fsS https://ai.ondralinek.cz/posts/end-of-encryption/ | grep -o 'data-comments-token="[^"]*"' | head -c 80
```

---

## Step 8 — End-to-end verification

1. Open `https://ai.ondralinek.cz/posts/end-of-encryption/` (and `/cs/posts/end-of-encryption/`).
2. Confirm DevTools Network shows `GET https://comments.ondralinek.cz/v1/comments?...` returning `200 OK` with `X-Comments-Token`, `X-Comments-Timestamp`, `X-Comments-Nonce`, `X-Comments-Signature`.
3. Submit a test comment with your email; verify `POST /v1/comments` returns `200 OK` and you receive the verification email with a 24-hour signed magic link.
4. Click the link; verify the confirmation page appears and reloading the article displays the published comment.
5. Verify silent drop on invalid `POST`:
   ```sh
   curl -i -X POST https://comments.ondralinek.cz/v1/comments \
     -H 'Content-Type: application/json' \
     -d '{"site":"ai","post":"/posts/end-of-encryption/","author":"Bad","email":"bad@example.com","body":"no sig"}'
   # Expected: HTTP/2 200 {"status":"ok"} and journalctl shows "dropped POST comment"
   ```
6. Run `web-launch-check https://ai.ondralinek.cz` and `journalctl -u comments -n 30`.

---

## Onboarding additional blogs (`kcna`, `go-blog`, etc.)

To enable comments on any other Hugo blog `<site>`:

1. Generate keypair:
   ```sh
   sudo /usr/local/bin/comments-keygen -name <site> -out /etc/comments/keys
   sudo chown deploy:deploy /etc/comments/keys/<site>.ec.key.pem
   sudo chmod 0600 /etc/comments/keys/<site>.ec.key.pem
   sudo chmod 0644 /etc/comments/keys/<site>.ec.pub.pem
   ```
2. Add `[site.<site>]` to `/etc/comments/sites.toml` and `sudo systemctl reload-or-restart comments.service`.
3. Copy `integration/hugo/comments.html` + `integration/hugo/comments.js` from `ondrej-li/comments` into the blog repo, add `https://comments.ondralinek.cz` to that blog's CSP `connect-src` and `form-action`, and add `data/comments_token.json` to `.gitignore`.
4. Switch that blog's entry in `/etc/site-deploy/sites.toml` to `build = "cmd"` with `["/usr/local/bin/hugo-build-with-comments", "<site>", "/etc/comments/keys/<site>.ec.key.pem"]`.
