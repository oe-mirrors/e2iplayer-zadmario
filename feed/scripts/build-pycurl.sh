#!/bin/sh
# pycurl.so for Python 2.7 with its own libcurl, OpenSSL and zlib linked in: the
# Python 2 images (VTi) bring a libcurl that is too old for many sites (VTi 15:
# 7.42.1 with GnuTLS, no TLS 1.3). Python 3 images have a current python3-pycurl.
# Runs natively in a container of the target platform whose glibc is older than
# GLIBC_MAX (images in .github/workflows/feed-build.yml): the module loads into the
# enigma2 process, so only its libc and its Python come from the image.
. "$(dirname "$0")/common.sh"
PYVER=${PYVER:?PYVER is not set}
# VTi 15 has glibc 2.21, the oldest image the feed is tested on
GLIBC_MAX=2.21

CFLAGS="-Os -fPIC -ffunction-sections -fdata-sections"
LDFLAGS=""
export CFLAGS LDFLAGS

log "zlib $ZLIB_VERSION"
fetch_tar zlib "$ZLIB_URL" "$ZLIB_SHA256"
(
    cd "$WORK/src/zlib"
    ./configure --static --prefix="$PREFIX"
    make -j"$JOBS" libz.a
    make install
) > "$WORK/zlib.log" 2>&1 || { tail -n 40 "$WORK/zlib.log"; exit 1; }

log "OpenSSL $OPENSSL_VERSION"
fetch_tar openssl "$OPENSSL_URL" "$OPENSSL_SHA256"
(
    cd "$WORK/src/openssl"
    # no-atexit / no-dso: the module lives in the enigma2 process next to the image's own OpenSSL
    ./Configure "$OPENSSL_TARGET" no-shared no-tests no-docs no-apps no-module no-dso no-engine no-atexit \
        --prefix="$PREFIX" --libdir=lib --openssldir=/etc/ssl -Os -fPIC -ffunction-sections -fdata-sections
    make -j"$JOBS" build_libs
    make install_dev
) > "$WORK/openssl.log" 2>&1 || { tail -n 40 "$WORK/openssl.log"; exit 1; }

# the options of build-libs.sh
log "libcurl $CURL_VERSION"
fetch_tar curl "$CURL_URL" "$CURL_SHA256"
(
    cd "$WORK/src/curl"
    PKG_CONFIG=false LIBS="-ldl -lpthread" ./configure --prefix="$PREFIX" --disable-shared --enable-static --with-pic \
        --with-openssl="$PREFIX" --with-zlib="$PREFIX" --without-libpsl --without-libidn2 \
        --without-nghttp2 --without-brotli --without-zstd --without-libssh2 \
        --disable-ldap --disable-ldaps --disable-rtsp --disable-dict --disable-telnet \
        --disable-tftp --disable-pop3 --disable-imap --disable-smtp --disable-gopher \
        --disable-mqtt --disable-smb --disable-manual --disable-docs \
        --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt --with-ca-path=/etc/ssl/certs
    make -j"$JOBS" -C lib
    make -C lib install
    make -C include install
) > "$WORK/curl.log" 2>&1 || { tail -n 40 "$WORK/curl.log"; exit 1; }

log "pycurl $PYCURL_VERSION for Python $PYVER"
fetch_tar pycurl "$PYCURL_URL" "$PYCURL_SHA256"
apply_patches "$WORK/src/pycurl" "$FEED/patches/pycurl"
(
    cd "$WORK/src/pycurl"
    # INCLUDEPY: Debian's Python 2 sysconfig paths point to /usr/local
    PYINC=$(python"$PYVER" -c "import sysconfig; print(sysconfig.get_config_var('INCLUDEPY'))")
    # only the init function is visible: the symbols of the image's libcurl / OpenSSL
    # in the same process stay apart from the ones linked in here
    echo '{ global: initpycurl; local: *; };' > pycurl.map
    $CC src/*.c -shared -fPIC -Os -fno-strict-aliasing -D_FILE_OFFSET_BITS=64 \
        -DPYCURL_VERSION="\"$PYCURL_VERSION\"" -DHAVE_CURL_SSL=1 -DHAVE_CURL_OPENSSL=1 \
        -DCURL_DISABLE_TYPECHECK -DCURL_DISABLE_DEPRECATION -DCURL_STATICLIB \
        -I"$PREFIX/include" -I"$PYINC" -o pycurl.so \
        "$PREFIX/lib/libcurl.a" "$PREFIX/lib/libssl.a" "$PREFIX/lib/libcrypto.a" "$PREFIX/lib/libz.a" \
        -lpthread -ldl -Wl,--gc-sections -Wl,-Bsymbolic -Wl,--version-script=pycurl.map
    "$STRIP" --strip-unneeded pycurl.so

    objdump -p pycurl.so | grep NEEDED
    need=$(objdump -T pycurl.so | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1)
    echo "needs $need"
    if [ "$(printf '%s\n' "${need#GLIBC_}" "$GLIBC_MAX" | sort -V | tail -n 1)" != "$GLIBC_MAX" ]; then
        objdump -T pycurl.so | grep "$need"
        echo "newer than glibc $GLIBC_MAX"
        exit 1
    fi
    # PyUnicodeUCS2_* / PyUnicodeUCS4_*: the images are UCS2, Debian is UCS4
    if objdump -T pycurl.so | grep PyUnicodeUCS; then
        echo "bound to one unicode width"
        exit 1
    fi
    install -m 0644 pycurl.so "$OUT/pycurl.so_py$PYVER"
    ls -l "$OUT/pycurl.so_py$PYVER"
)

log "test"
mkdir -p "$WORK/pycurltest"
cp "$OUT/pycurl.so_py$PYVER" "$WORK/pycurltest/pycurl.so"
(cd "$WORK/pycurltest" && python"$PYVER" "$FEED/scripts/test-pycurl.py" "$PYCURL_VERSION" "$CURL_VERSION" "$OPENSSL_VERSION")
