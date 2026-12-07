#!/bin/sh
# curl-impersonate: the upstream release binary for the platform, checked against
# its sha256, stripped and packed with UPX --lzma (as oe-alliance does with
# upx-compress). Runs on the build host, STRIP may name a cross strip.
. "$(dirname "$0")/common.sh"

eval "URL=\${CURLIMP_URL_$PLAT:-}"
eval "SHA=\${CURLIMP_SHA256_$PLAT:-}"
if [ -z "$URL" ]; then
    echo "no curl-impersonate for $PLAT"
    exit 0
fi

log "curl-impersonate $CURLIMP_VERSION"
F="$WORK/dl/$(basename "$URL")"
[ -f "$F" ] || curl -fsSL --retry 3 -o "$F" "$URL"
echo "$SHA  $F" | sha256sum -c -
rm -rf "$WORK/src/curlimp"
mkdir -p "$WORK/src/curlimp"
tar -xf "$F" -C "$WORK/src/curlimp"
BIN=$(find "$WORK/src/curlimp" -type f -name curl-impersonate | head -n 1)
test -n "$BIN"
# the release builds say "curl-impersonate/local" in --version (built without a git
# tag; the OE-A recipe passes -DCURL_IMPERSONATE_VERSION=${PV}): write the version
# of sources.lock there, NUL-padded in place, so the setup can read it
python3 - "$BIN" "$CURLIMP_VERSION" <<'EOF'
import sys
path, version = sys.argv[1], sys.argv[2].encode()
old = b'curl-impersonate/local\0'
with open(path, 'rb') as f:
    data = f.read()
if data.count(old) != 1:
    sys.exit('%s: "curl-impersonate/local" found %d times' % (path, data.count(old)))
if len(version) > len(b'local'):
    sys.exit('version %s does not fit in place of "local"' % version.decode())
new = b'curl-impersonate/' + version + b'\0' * (len(b'local') - len(version) + 1)
with open(path, 'wb') as f:
    f.write(data.replace(old, new))
print('curl-impersonate/%s written' % version.decode())
EOF
${STRIP:-strip} -s "$BIN"
upx -q --best --lzma "$BIN"
install -m 0755 "$BIN" "$OUT/curl-impersonate"
ls -l "$OUT/curl-impersonate"
