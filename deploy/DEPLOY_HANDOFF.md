# Deployment Handoff — `comments.ondralinek.cz` & `ai.ondralinek.cz`

Self-contained runbook for the **`deploy` account agent** to deploy (or upgrade)
the shared Go + SQLite comments service (`ondrej-li/comments`), automated
zero-tool LLM abuse moderation (`comments-moderate.timer`), and build-time
static comment embedding for `ai.ondralinek.cz` (and any future Hugo blog).

## End-to-end architecture

1. **Submission (`POST /v1/comments`):** Browser signs the submission with a
   fresh Web Crypto HMAC-SHA256 (timestamp + random nonce + SHA-256 body hash)
   keyed by the blog's ECDSA P-256 build token. `comments-server` verifies both
   signatures, honeypot, and rate limits, and **always returns `HTTP 200 OK`**.
   Valid submissions save a `pending` row (only `SHA-256(email)` is stored—no
   plaintext email) and send a styled `multipart/alternative` (plain text +
   light/dark HTML) email with a 24-hour EC-signed verification link.
2. **Verification (`GET /v1/verify?token=...`):** Clicking the link within 24 h
   atomically flips the comment from `pending` → `verified` and tells the reader
   that their comment will appear within a few minutes after an automated check.
3. **Automated abuse check (`comments-moderate.timer`, every 2 min):** Runs
   `comments-moderate` using a **zero-tool** DeepSeek JSON classifier (random
   untrusted-text boundary, deterministic URL pre-filter, fail-closed on low
   confidence or API error):
   - High-confidence `approve` → marks `published` (and emails owner a quiet
     notice with a 7-day signed **Hide** link).
   - High-confidence `reject` → marks `rejected` (never published).
   - Borderline / error → marks `escalated` and emails owner signed one-click
     **Approve** and **Reject** links (`/v1/moderate?token=...`).
4. **Static embedding (`hugo-build-with-comments`):** Before `hugo --minify`,
   `comments-sign` writes a fresh EC token (`data/comments_token.json`) and
   `comments-export` fetches all `published` comments from loopback
   `http://127.0.0.1:8091/internal/export?site=<id>` into
   `data/comments_published.json`. Hugo bakes every published comment directly
   into the static HTML—**zero client-side `GET` requests, works without JS**.

---

## Step 1 — DNS

Add DNS records for `comments.ondralinek.cz`:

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
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-server   ./cmd/comments-server
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-sign     ./cmd/comments-sign
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-keygen   ./cmd/comments-keygen
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-export   ./cmd/comments-export
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-moderate ./cmd/comments-moderate

sudo install -m 0755 -o root -g root bin/comments-sign     /usr/local/bin/comments-sign
sudo install -m 0755 -o root -g root bin/comments-keygen   /usr/local/bin/comments-keygen
sudo install -m 0755 -o root -g root bin/comments-export   /usr/local/bin/comments-export
sudo install -m 0755 -o root -g root deploy/scripts/hugo-build-with-comments.sh /usr/local/bin/hugo-build-with-comments

# The two binaries that run as the `comments` account are installed by the agent
# account from CI (see "Keeping the binaries current" below), so they live in a
# directory that account owns and /usr/local/bin/<name> is only a symlink - the
# unit keeps its path, and app-deploy can replace the file. Do this once:
sudo install -d -m 0755 -o agent -g agent /var/lib/app-deploy/comments
sudo install -m 0755 -o agent -g agent bin/comments-server   /var/lib/app-deploy/comments/comments-server
sudo install -m 0755 -o agent -g agent bin/comments-moderate /var/lib/app-deploy/comments/comments-moderate
sudo ln -sfn /var/lib/app-deploy/comments/comments-server   /usr/local/bin/comments-server
sudo ln -sfn /var/lib/app-deploy/comments/comments-moderate /usr/local/bin/comments-moderate
```

**Why only three of the five are root-owned.** `comments-sign`, `comments-export`
and `comments-keygen` are executed by the *site build*, which runs as `deploy`,
and `deploy` has full sudo. A file the agent account could rewrite there would be
a path to root, so those stay root-owned and are updated by hand. `comments-server`
and `comments-moderate` run as the `comments` account inside their units, so the
agent installing them only reaches that account. Do not "simplify" this by moving
all five into the agent's directory, and do not have the build call a binary from
there.

### Keeping the binaries current

Pushing to `main` is enough for the two daemons — no checkout, no build step:

1. `CI` uploads `comments-linux-arm64` (`linux/arm64`, stripped) for every push to
   `main`.
2. On the VPS box, `app-deploy.timer` (agent account, every 5 min) takes the
   newest **successful** run, installs `comments-server` and `comments-moderate`
   into `/var/lib/app-deploy/comments/`, restarts `comments.service` once, and
   checks `http://127.0.0.1:8091/healthz`. A failed check puts both files back,
   restarts, and mails `admin@ondralinek.cz`.

```sh
app-deploy status                          # what is running vs. what CI built
app-deploy run --app comments --dry-run    # what a deploy would do
sudo vps-site service logs comments.service
```

`comments-server` prints the commit it was built from at startup, so the running
binary can be identified without guessing from file mtimes:

```sh
sudo vps-site service logs comments.service | grep listening
#   ... msg="comments-server listening" addr=127.0.0.1:8091 sites=2 version=014afb7
/var/lib/app-deploy/comments/comments-server -version
#   014afb7
```

`comments.service` runs as its own account, which `vps-site service install`
refuses by design, so its name is listed in `/etc/site-deploy/adoptable-units`:
that grants the agent account start/stop/restart/status/logs for it (never
install, edit or remove). Without that line `app-deploy` cannot restart the unit
and reports `restart failed ... is not a unit this helper may control`.

The other three executables and `hugo-build-with-comments` are **not** deployed
automatically. When they change, run the matching `sudo install` lines from a
fresh `~/comments` checkout and rebuild the affected sites (`site-deploy run`)
so `data/comments_published.json` matches the new format.

*(Note: if upgrading an existing `comments.db` created before moderation was added, either remove the empty test DB or recreate the table so the new `verified`/`rejected`/`escalated` columns and `CHECK` constraint apply cleanly. `migrate()` uses `CREATE TABLE IF NOT EXISTS`, so an old database keeps its old `CHECK (status IN ('pending','published'))` and every `verified` write then fails at runtime. Check with: `python3 -c "import sqlite3;print(sqlite3.connect('/var/lib/comments/comments.db').execute(\"select sql from sqlite_master where name='comments'\").fetchone()[0])"`.)*

**Upgrade order matters.** `hugo-build-with-comments` now calls `comments-export`, which needs
`/internal/export` on the *running* server. Install and restart `comments-server` **before** the
new wrapper, or the next `site-deploy` fails and the old site is kept.

---

## Step 3 — Service user, directories, and EC P-256 keys

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin comments || true
sudo install -d -o root -g root -m 0755 /etc/comments /etc/comments/keys /var/www/comments

# 1. Server magic-link & owner-moderation EC P-256 keypair (readable ONLY by `comments`)
sudo /usr/local/bin/comments-keygen -name magic -out /etc/comments/keys
sudo chown comments:comments /etc/comments/keys/magic.ec.key.pem
sudo chmod 0600 /etc/comments/keys/magic.ec.key.pem
sudo chmod 0644 /etc/comments/keys/magic.ec.pub.pem

# 2. Per-blog EC P-256 keypair for `ai` (private key readable ONLY by `deploy`!)
sudo /usr/local/bin/comments-keygen -name ai -out /etc/comments/keys
sudo chown deploy:deploy /etc/comments/keys/ai.ec.key.pem
sudo chmod 0600 /etc/comments/keys/ai.ec.key.pem
sudo chmod 0644 /etc/comments/keys/ai.ec.pub.pem
```

---

## Step 4 — Configure `/etc/comments/sites.toml`, moderator key, and Postfix sender

```sh
sudo install -m 0640 -o root -g comments ~/comments/deploy/sites.example.toml /etc/comments/sites.toml

# Provide DEEPSEEK_API_KEY to comments-moderate.service (0600 comments:comments).
# The key on this box already lives in /etc/agentbox/env (and [llm] api_key in
# /etc/vpsagent/config.toml); copy it without printing it:
key=$(sudo sh -c 'grep -hoE "^[[:space:]]*(export[[:space:]]+)?DEEPSEEK_API_KEY=.*" /etc/agentbox/env \
  | head -1 | sed -E "s/^(export[[:space:]]+)?DEEPSEEK_API_KEY=//; s/^[\"\x27]//; s/[\"\x27]$//"')
printf 'DEEPSEEK_API_KEY=%s\n' "$key" | sudo install -m 0600 -o comments -g comments /dev/stdin /etc/comments/moderator.env
unset key
# Prove the unit will see it, without revealing it:
sudo -u comments sh -c 'set -a; . /etc/comments/moderator.env; set +a; echo "key length ${#DEEPSEEK_API_KEY}"'
```

Check local Postfix policy on `127.0.0.1:25`:
- The default sender address is configurable in `/etc/comments/sites.toml` (`[smtp] from = "noreply@ondralinek.cz"`, with optional per-blog `[site.<id>] from_email` overrides).
- Ensure `noreply@ondralinek.cz` is aliased (or accepted as a valid sender) in `/etc/postfix/virtual` so bounces/SPF/DMARC checks stay clean, or override `[smtp] from` in `/etc/comments/sites.toml`.
- **The EHLO name must be a fully-qualified domain name.** This box runs Postfix with
  `smtpd_helo_restrictions = reject_non_fqdn_helo_hostname, reject_invalid_helo_hostname`, and it
  applies that at `RCPT TO`. Both `comments-server` and `comments-moderate` send the domain of
  `[smtp] from` (`ondralinek.cz`) unless `[smtp] helo` overrides it.

---

## Step 5 — Install and start systemd units

```sh
sudo install -m 0644 -o root -g root ~/comments/deploy/systemd/comments.service          /etc/systemd/system/comments.service
sudo install -m 0644 -o root -g root ~/comments/deploy/systemd/comments-moderate.service /etc/systemd/system/comments-moderate.service
sudo install -m 0644 -o root -g root ~/comments/deploy/systemd/comments-moderate.timer   /etc/systemd/system/comments-moderate.timer
sudo systemctl daemon-reload
sudo systemctl enable --now comments.service comments-moderate.timer

# Let the agent account restart the unit it deploys binaries into. One name per
# line; the file is root-owned and read by vps-site (publish/../deploy/install.sh
# writes it, and a manual edit is fine).
grep -qx comments.service /etc/site-deploy/adoptable-units ||
    echo comments.service | sudo tee -a /etc/site-deploy/adoptable-units

curl -fsS http://127.0.0.1:8091/healthz
curl -fsS 'http://127.0.0.1:8091/internal/export?site=ai'
```

---

## Step 6 — Install nginx vhost + TLS and update `ai.ondralinek.cz` CSP

```sh
# 1. HTTP bootstrap vhost for ACME (skip if TLS cert already exists)
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments-headers.conf /etc/nginx/snippets/comments-headers.conf
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments-http.conf /etc/nginx/sites-available/comments
sudo ln -sfn /etc/nginx/sites-available/comments /etc/nginx/sites-enabled/comments
sudo nginx -t && sudo systemctl reload nginx

# 2. Issue TLS cert (skip if already issued)
sudo certbot certonly --webroot -w /var/www/comments -d comments.ondralinek.cz

# 3. Install HTTPS vhost (blocks /internal/ publicly!)
sudo install -m 0644 -o root -g root ~/comments/deploy/nginx/comments.conf /etc/nginx/sites-available/comments
sudo nginx -t && sudo systemctl reload nginx

# 4. Update ai.ondralinek.cz CSP headers (adds https://comments.ondralinek.cz to connect-src & form-action)
sudo install -m 0644 -o root -g root ~/ai/deploy/nginx/ai-headers.conf /etc/nginx/snippets/ai-headers.conf
sudo nginx -t && sudo systemctl reload nginx
```

Verify externally:
```sh
curl -fsS https://comments.ondralinek.cz/healthz
curl -sSI https://comments.ondralinek.cz/internal/export?site=ai | head -1   # must be 404!
```

---

## Step 7 — Wire `site-deploy` for `ai` so approved comments embed statically

In `vps/deploy/sites.toml` (and `/etc/site-deploy/sites.toml`), update `[site.ai]`:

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
# Rebuild every 5 minutes so newly moderated comments embed statically right away
# (Hugo build takes ~70 ms).
max_age = 300
```

Apply and trigger a deploy:

```sh
cd ~/vps && sudo ./deploy/install.sh
sudo systemctl start site-deploy.service
site-status --site ai
```

`site-deploy` skips a site whose commit and marker already match, so the first run after this
change deploys nothing and mints no token. Either wait for `max_age` (five minutes) or force one
rebuild by dropping the recorded state:

```sh
sudo rm -f /home/deploy/.local/state/site-deploy/ai.json /var/lib/site-deploy/ai.json
sudo systemctl start site-deploy.service
curl -fsS https://ai.ondralinek.cz/posts/end-of-encryption/ | grep -o 'data-comments-token' | head -1
```

---

## Step 8 — End-to-end verification

1. Open `https://ai.ondralinek.cz/posts/end-of-encryption/` (and `/cs/posts/end-of-encryption/`): confirm **zero** `GET` calls to `comments.ondralinek.cz` on page load and that the form is visible.
2. Submit a test comment; verify `POST /v1/comments` returns `200 OK` and you receive the styled HTML + plain-text email (check light & dark rendering in Gmail / Apple Mail).
3. Click the verification link; verify `/v1/verify` displays *"Thanks—your comment is verified and will appear on the article within a few minutes after an automated check."*
4. Watch `journalctl -u comments-moderate -n 20` (or trigger `sudo systemctl start comments-moderate.service`), confirm it auto-approves cleanly, and confirm after the next `site-deploy` cycle that the comment is **statically embedded in the page HTML** (`curl -fsS https://ai.ondralinek.cz/posts/end-of-encryption/ | grep '<li class="comment-item"'`).
5. Confirm an unsigned `POST` returns `HTTP 200 OK` and drops silently without emailing:
   ```sh
   curl -i -X POST https://comments.ondralinek.cz/v1/comments \
     -H 'Content-Type: application/json' \
     -d '{"site":"ai","post":"/posts/end-of-encryption/","author":"Bad","email":"bad@example.com","body":"no sig"}'
   ```
6. Run `web-launch-check https://ai.ondralinek.cz` — it is installed for the `agent`
   account (`sudo -u agent -H bash -lc 'web-launch-check https://ai.ondralinek.cz'`), not on
   `deploy`'s PATH.

`sqlite3` is not installed on this host; use `python3 -c "import sqlite3; ..."` for the checks
above.

---

## Onboarding `kcna.ondralinek.cz` (with DPRK email theme)

One-command idempotent activation (run on the VPS as `deploy`, without outer `sudo` — pulls only public `comments` and `kcna` repos, no private `vps` SSH token needed):

```sh
cd ~/comments && git pull --ff-only && ./deploy/enable-kcna.sh
```

Or step by step:

1. Rebuild and install updated `comments-server` and `comments-moderate` binaries (for `email_theme = "dprk"` and `moderation_note`):
   ```sh
   cd ~/comments && git pull --ff-only
   GOTOOLCHAIN=local go test -count=1 ./...
   CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-server   ./cmd/comments-server
   CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-moderate ./cmd/comments-moderate
   sudo install -m 0755 -o root -g root bin/comments-server   /usr/local/bin/comments-server
   sudo install -m 0755 -o root -g root bin/comments-moderate /usr/local/bin/comments-moderate
   ```
2. Generate the `kcna` EC P-256 keypair:
   ```sh
   sudo /usr/local/bin/comments-keygen -name kcna -out /etc/comments/keys
   sudo chown deploy:deploy /etc/comments/keys/kcna.ec.key.pem
   sudo chmod 0600 /etc/comments/keys/kcna.ec.key.pem
   sudo chmod 0644 /etc/comments/keys/kcna.ec.pub.pem
   ```
3. Add `[site.kcna]` (from `deploy/sites.example.toml`, including `email_theme = "dprk"` and `moderation_note`) to `/etc/comments/sites.toml`, then restart `comments.service`:
   ```sh
   sudo systemctl restart comments.service
   curl -fsS 'http://127.0.0.1:8091/internal/export?site=kcna'
   ```
4. Update `kcna` CSP headers and `site-deploy` manifest, then trigger one rebuild:
   ```sh
   cd ~/kcna && git pull --ff-only
   sudo install -m 0644 -o root -g root ~/kcna/deploy/nginx/kcna-headers.conf /etc/nginx/snippets/kcna-headers.conf
   sudo nginx -t && sudo systemctl reload nginx

   cd ~/vps && git pull --ff-only
   sudo ./deploy/install.sh
   sudo rm -f /home/deploy/.local/state/site-deploy/kcna.json /var/lib/site-deploy/kcna.json
   sudo systemctl start site-deploy.service
   site-status --site kcna
   ```

## Onboarding additional blogs (`go-blog`, etc.)

1. Generate keypair: `comments-keygen -name <site> -out /etc/comments/keys` (`deploy:deploy 0600` on `.key.pem`, `0644` on `.pub.pem`).
2. Add `[site.<site>]` to `/etc/comments/sites.toml` and `sudo systemctl restart comments.service`.
3. Copy `integration/hugo/comments.html` + `integration/hugo/comments.js` into the blog repo, add `https://comments.ondralinek.cz` to its CSP `connect-src` & `form-action`, and add `data/comments_token.json` + `data/comments_published.json` to `.gitignore`.
4. Switch that blog's `[site.<site>]` in `/etc/site-deploy/sites.toml` to `build = "cmd"` with `["/usr/local/bin/hugo-build-with-comments", "<site>", "/etc/comments/keys/<site>.ec.key.pem"]` and `max_age = 300`.
