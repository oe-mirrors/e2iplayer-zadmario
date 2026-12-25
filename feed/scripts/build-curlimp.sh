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
# glibc 2.21 (VTi 15) crashes while it loads the release binary: with BIND_NOW its
# ld.so takes DT_REL and DT_JMPREL as one table, but the linker put the exception
# index between them. With lazy binding it handles them one by one. The PLT GOT is
# then written at run time, so the read-only protection (RELRO) has to go as well.
python3 - "$BIN" <<'EOF'
import struct, sys
path = sys.argv[1]
with open(path, 'rb') as f:
    data = bytearray(f.read())
if data[:6] != b'\x7fELF\x01\x01':
    sys.exit('%s: not a 32-bit little endian ELF' % path)
PT_NULL, PT_DYNAMIC, PT_GNU_RELRO = 0, 2, 0x6474e552
# DT_FLAGS: DF_BIND_NOW, DT_FLAGS_1: DF_1_NOW
NOW = {0x1e: 8, 0x6ffffffb: 1}
phoff, = struct.unpack_from('<I', data, 28)
phentsize, phnum = struct.unpack_from('<HH', data, 42)
done = []
for ph in range(phoff, phoff + phnum * phentsize, phentsize):
    ptype, off, _, _, size = struct.unpack_from('<5I', data, ph)
    if ptype == PT_GNU_RELRO:
        struct.pack_into('<I', data, ph, PT_NULL)
        done.append('RELRO')
    elif ptype == PT_DYNAMIC:
        for pos in range(off, off + size, 8):
            tag, value = struct.unpack_from('<II', data, pos)
            if tag == 0:
                break
            if tag in NOW and value & NOW[tag]:
                struct.pack_into('<I', data, pos + 4, value & ~NOW[tag])
                done.append('tag %#x' % tag)
if sorted(done) != ['RELRO', 'tag 0x1e', 'tag 0x6ffffffb']:
    sys.exit('%s: unexpected layout, changed only %s' % (path, done))
with open(path, 'wb') as f:
    f.write(data)
print('lazy binding: %s' % ', '.join(done))
EOF
upx -q --best --lzma "$BIN"
install -m 0755 "$BIN" "$OUT/curl-impersonate"
ls -l "$OUT/curl-impersonate"
