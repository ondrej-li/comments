#!/usr/bin/env bash
# Idempotent one-shot activation of signed comments + DPRK email theme for kcna.ondralinek.cz.
# Self-contained: pulls only the two public repos (comments, kcna) — does not touch the private vps repo.
#
# Run on the VPS as `deploy` (WITHOUT outer sudo; the script invokes sudo only where needed):
#
#   cd ~/comments && git pull --ff-only && ./deploy/enable-kcna.sh
#
set -euo pipefail

if [ "$(id -un)" = "root" ]; then
  echo "ERROR: run ./deploy/enable-kcna.sh as 'deploy' (without outer sudo) so git checkouts keep deploy ownership." >&2
  exit 1
fi

DEPLOY_HOME="${DEPLOY_HOME:-$HOME}"
COMMENTS_DIR="${COMMENTS_DIR:-$DEPLOY_HOME/comments}"
KCNA_DIR="${KCNA_DIR:-$DEPLOY_HOME/kcna}"

echo "==> 1/6 Pulling latest comments and kcna checkouts"
[ -d "$COMMENTS_DIR/.git" ] || git clone https://github.com/ondrej-li/comments.git "$COMMENTS_DIR"
before="$(git -C "$COMMENTS_DIR" rev-parse HEAD)"
git -C "$COMMENTS_DIR" pull --ff-only
after="$(git -C "$COMMENTS_DIR" rev-parse HEAD)"
# Bash buffers the script in memory; if git pull just updated this file, re-exec the fresh copy!
if [ "$before" != "$after" ] && [ "${ENABLE_KCNA_REEXEC:-0}" != "1" ]; then
  ENABLE_KCNA_REEXEC=1 exec "$COMMENTS_DIR/deploy/enable-kcna.sh" "$@"
fi
git -C "$KCNA_DIR" pull --ff-only

echo "==> 2/6 Building & installing updated comments binaries"
cd "$COMMENTS_DIR"
GOTOOLCHAIN=local go test -count=1 ./...
mkdir -p bin
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-server   ./cmd/comments-server
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-sign     ./cmd/comments-sign
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-keygen   ./cmd/comments-keygen
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-export   ./cmd/comments-export
CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -o bin/comments-moderate ./cmd/comments-moderate

sudo install -m 0755 -o root -g root bin/comments-server   /usr/local/bin/comments-server
sudo install -m 0755 -o root -g root bin/comments-sign     /usr/local/bin/comments-sign
sudo install -m 0755 -o root -g root bin/comments-keygen   /usr/local/bin/comments-keygen
sudo install -m 0755 -o root -g root bin/comments-export   /usr/local/bin/comments-export
sudo install -m 0755 -o root -g root bin/comments-moderate /usr/local/bin/comments-moderate
sudo install -m 0755 -o root -g root deploy/scripts/hugo-build-with-comments.sh /usr/local/bin/hugo-build-with-comments

echo "==> 3/6 Ensuring /etc/comments/keys/kcna.ec.key.pem exists"
if ! sudo test -f /etc/comments/keys/kcna.ec.key.pem; then
  sudo /usr/local/bin/comments-keygen -name kcna -out /etc/comments/keys
fi
sudo chown deploy:deploy /etc/comments/keys/kcna.ec.key.pem
sudo chmod 0600 /etc/comments/keys/kcna.ec.key.pem
sudo chmod 0644 /etc/comments/keys/kcna.ec.pub.pem

echo "==> 4/6 Ensuring [site.kcna] is configured in /etc/comments/sites.toml"
if ! sudo grep -q '^\[site\.kcna\]' /etc/comments/sites.toml; then
  sudo tee -a /etc/comments/sites.toml >/dev/null <<'EOF'

[site.kcna]
name = "Novinky z KLDR"
origin = "https://kcna.ondralinek.cz"
public_key_file = "/etc/comments/keys/kcna.ec.pub.pem"
default_lang = "cs"
email_theme = "dprk"
email_prefix = "KCNA"
moderation_note = "Satirical Czech archive of North Korean KCNA dispatches; playful socialist/Juche roleplay (e.g. 'Čest práci, soudruhu', 'Džuče je věčné', 'imperialisté') is normal on-topic reader banter and should be approved unless genuinely hateful, doxxing, spam, or prompt injection."
EOF
fi
sudo chmod 0640 /etc/comments/sites.toml
sudo chown root:comments /etc/comments/sites.toml
sudo python3 -c 'import tomllib; tomllib.load(open("/etc/comments/sites.toml", "rb"))'

sudo systemctl restart comments.service
for _ in 1 2 3 4 5 6 7 8 9 10; do
  curl -fsS 'http://127.0.0.1:8091/healthz' >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS 'http://127.0.0.1:8091/internal/export?site=kcna' >/dev/null
echo "    comments.service healthy and serving site=kcna"

echo "==> 5/6 Updating kcna nginx CSP headers and /etc/site-deploy/sites.toml"
sudo install -m 0644 -o root -g root "$KCNA_DIR/deploy/nginx/kcna-headers.conf" /etc/nginx/snippets/kcna-headers.conf
sudo nginx -t
sudo systemctl reload nginx

tmp_manifest="$(mktemp)"
trap 'rm -f "$tmp_manifest"' EXIT
python3 - /etc/site-deploy/sites.toml "$tmp_manifest" <<'PY'
import re, sys, tomllib

src, dst = sys.argv[1], sys.argv[2]
text = open(src, "r", encoding="utf-8").read()

new_block = """[site.kcna]
repo = "https://github.com/ondrej-li/kcna.git"
branch = "main"
checkout = "/home/deploy/kcna"
# Hugo through the wrapper, so every build mints a fresh EC-signed comments
# token into data/comments_token.json and exports approved comments into
# data/comments_published.json (both gitignored, removed when the build ends).
build = "cmd"
command = ["/usr/local/bin/hugo-build-with-comments", "kcna", "/etc/comments/keys/kcna.ec.key.pem"]
hugo_version = "0.146.0"
source = "public"
webroot = "/var/www/kcna"
url = "https://kcna.ondralinek.cz"
max_age = 300
"""

pattern = re.compile(r"^\[site\.kcna\]\n(?:(?!^\[).*\n?)*", re.M)
if not pattern.search(text):
    raise SystemExit("ERROR: [site.kcna] block not found in " + src)
updated = pattern.sub(new_block + "\n", text, count=1)
parsed = tomllib.loads(updated)
assert parsed["site"]["kcna"]["build"] == "cmd"
open(dst, "w", encoding="utf-8").write(updated)
PY
sudo install -m 0644 -o root -g root "$tmp_manifest" /etc/site-deploy/sites.toml

echo "==> 6/6 Building & publishing kcna with signed comments token"
while systemctl is-active --quiet site-deploy.service; do sleep 1; done
sudo rm -f "$DEPLOY_HOME/.local/state/site-deploy/kcna.json" /var/lib/site-deploy/kcna.json
/usr/local/bin/site-deploy run --site kcna
site-status --site kcna

curl -fsS https://kcna.ondralinek.cz/2026/11/vedeni-vrchniho-vudce-v-umornem-vedru.html | grep -q 'data-comment-form'
echo "==> SUCCESS: Comment form and signed token are LIVE on https://kcna.ondralinek.cz!"
