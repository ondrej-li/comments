#!/usr/bin/env bash
# Build a Hugo blog with a fresh ECDSA-signed comments build token.
# Installed at /usr/local/bin/hugo-build-with-comments (0755) for site-deploy.
#
# Usage:
#   hugo-build-with-comments <site-id> <ec-private-key-path>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <site-id> <ec-private-key-path>" >&2
  exit 2
fi

SITE_ID="$1"
KEY_PATH="$2"
HUGO_VERSION="${HUGO_VERSION:-0.146.0}"

installed="$(hugo version | awk '{print $2}' | sed -E 's/^v//; s/-[0-9a-f]{7,}$//')"
if [ "$installed" != "$HUGO_VERSION" ]; then
  echo "ERROR: Hugo $installed installed, expected $HUGO_VERSION" >&2
  exit 1
fi

trap 'rm -f data/comments_token.json' EXIT

/usr/local/bin/comments-sign -site "$SITE_ID" -key "$KEY_PATH" -out data/comments_token.json
hugo --minify --cleanDestinationDir
