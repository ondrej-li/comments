#!/usr/bin/env bash
# Idempotent one-shot activation of signed comments + DPRK email theme for kcna.ondralinek.cz.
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
VPS_DIR="${VPS_DIR:-$DEPLOY_HOME/vps}"

echo "==> 1/6 Pulling latest comments, kcna, and vps checkouts"
[ -d "$COMMENTS_DIR/.git" ] || git clone https://github.com/ondrej-li/comments.git "$COMMENTS_DIR"
git -C "$COMMENTS_DIR" pull --ff-only
git -C "$KCNA_DIR" pull --ff-only
git -C "$VPS_DIR" pull --ff-only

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

sudo systemctl restart comments.service
for _ in 1 2 3 4 5; do
  curl -fsS 'http://127.0.0.1:8091/healthz' >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS 'http://127.0.0.1:8091/internal/export?site=kcna' >/dev/null
echo "    comments.service healthy and serving site=kcna"

echo "==> 5/6 Updating kcna nginx CSP headers and site-deploy manifest"
sudo install -m 0644 -o root -g root "$KCNA_DIR/deploy/nginx/kcna-headers.conf" /etc/nginx/snippets/kcna-headers.conf
sudo nginx -t
sudo systemctl reload nginx

(cd "$VPS_DIR" && sudo ./deploy/install.sh)

echo "==> 6/6 Forcing fresh kcna build with signed comments token"
sudo rm -f "$DEPLOY_HOME/.local/state/site-deploy/kcna.json" /var/lib/site-deploy/kcna.json
sudo systemctl start site-deploy.service
site-status --site kcna

curl -fsS https://kcna.ondralinek.cz/2026/11/vedeni-vrchniho-vudce-v-umornem-vedru.html | grep -q 'data-comment-form'
echo "==> SUCCESS: Comment form and signed token are LIVE on https://kcna.ondralinek.cz!"
