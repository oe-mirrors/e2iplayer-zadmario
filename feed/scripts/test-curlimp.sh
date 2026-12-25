#!/bin/sh
# curl-impersonate needs glibc: run it in old Debians of the platform through
# docker + qemu-user - glibc 2.31 (older than any current image) and 2.19 (older
# than VTi 15 with 2.21, whose ld.so needs the change of build-curlimp.sh).
. "$(dirname "$0")/common.sh"

[ -f "$OUT/curl-impersonate" ] || { echo "no curl-impersonate for $PLAT"; exit 0; }
case "$PLAT" in
    armv7) DOCKER_PLATFORM=linux/arm/v7 ;;
    *) echo "no test image for $PLAT"; exit 1 ;;
esac

for IMAGE in debian:bullseye-slim debian/eol:jessie-slim; do
log "$IMAGE"
docker run --rm --platform "$DOCKER_PLATFORM" -e "CURLIMP_VERSION=$CURLIMP_VERSION" -v "$OUT:/out:ro" "$IMAGE" sh -euc '
    ldd --version | head -n 1
    /out/curl-impersonate --version | tee /tmp/v
    grep -q IMPERSONATE /tmp/v
    grep -q BoringSSL /tmp/v
    # build-curlimp.sh wrote the version in place of "local"
    grep -qF "curl-impersonate/$CURLIMP_VERSION" /tmp/v
    # the newest profile of this release
    /out/curl-impersonate --impersonate chrome154 -k -sS -o /dev/null -w "%{http_code} %{http_version}\n" https://www.example.com/ | tee /tmp/r
    grep -qE "^200 2" /tmp/r
'
done
