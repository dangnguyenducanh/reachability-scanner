#!/bin/sh
# Download the baseline osv-scanner v2.7.1 (official release binary) into data/bin/ and check its SHA-256.
# Run from the repository root:  sh eval/fetch_osv_scanner.sh [DEST_DIR]
set -eu
dest=${1:-data/bin}
want=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8     # line of osv-scanner_SHA256SUMS in the release
mkdir -p "$dest"
curl -sSfL -o "$dest/osv-scanner" https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64
got=$(sha256sum "$dest/osv-scanner" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
  echo "checksum mismatch: $got" >&2
  rm -f "$dest/osv-scanner"
  exit 1
fi
chmod +x "$dest/osv-scanner"
"$dest/osv-scanner" --version
