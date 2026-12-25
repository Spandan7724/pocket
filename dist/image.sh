#!/bin/sh
# Prepares an image for the download address: packed, described, and signed.
#   dist/image.sh IMAGE NAME VERSION ARCH KEY.pem OUT
# KEY.pem is an Ed25519 key (`openssl genpkey -algorithm ed25519`). OUT gets
# NAME/<first 16 digits of VERSION>/ARCH/, to be uploaded as it is. LEVEL: of zstd.
set -eu
image=$1 name=$2 version=$3 arch=$4 key=$5
dir=$6/$name/$(printf %.16s "$version")/$arch
mkdir -p "$dir"
file=$name.erofs.zst
zstd -q -f -T0 "-${LEVEL:-19}" "$image" -o "$dir/$file"
sha=$(sha256sum "$dir/$file" | cut -d' ' -f1)
printf '{"name":"%s","version":"%s","arch":"%s","file":"%s","size":%s,"sha256":"%s","unpacked":%s,"built":"%s"}\n' \
  "$name" "$version" "$arch" "$file" "$(stat -Lc %s "$dir/$file")" "$sha" "$(stat -Lc %s "$image")" \
  "$(date -u +%Y-%m-%d)" > "$dir/manifest.json"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
{ printf 'pocket image v1\n'; cat "$dir/manifest.json"; } > "$tmp/signed"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp/signed" -out "$tmp/sig"
base64 -w0 "$tmp/sig" > "$dir/manifest.json.sig"
