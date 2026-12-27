#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Builds the portable tests as Windows CE MIPS II PE programs and runs them
# under qemu-mipsel and cerun. See testing.md for the variables.
set -eu

: "${CLANG_BIN:?directory with clang, llvm-dlltool and lld-link}"
: "${COREDLL_DEF:?coredll.def from wince-sdk}"
: "${QEMU:?qemu-mipsel executable}"
: "${CERUN:?cerun built for mipsel}"
: "${MBEDTLS_SOURCE:?Mbed TLS 4.1 source tree}"
backend=${TLS_BACKEND:-mbedtls}
case $backend in
mbedtls) ;;
bearssl) : "${BEARSSL_SOURCE:?BearSSL 0.6 source tree}" ;;
*) echo "TLS_BACKEND must be mbedtls or bearssl" >&2; exit 2 ;;
esac

harness=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$harness/../.." && pwd)
# Every run gets its own new directory, so no object is ever stale or shared.
# It is kept when BUILD_DIR is set and removed otherwise.
if [ -n "${BUILD_DIR:-}" ]; then
    mkdir -p "$BUILD_DIR"
    build=$(mktemp -d "$(CDPATH='' cd -- "$BUILD_DIR" && pwd)/$backend.XXXXXX")
    echo "build directory: $build"
else
    build=$(mktemp -d "${TMPDIR:-/tmp}/rtaa-wince.XXXXXX")
    trap 'rm -rf "$build"' EXIT
    trap 'exit 1' HUP INT TERM
fi
[ $# -gt 0 ] || set -- tls receiver
# The object lists passed to the linker are split on spaces.
case $build in *[[:space:]]*) echo "the build directory must not contain spaces" >&2; exit 2 ;; esac
jobs=$(getconf _NPROCESSORS_ONLN)

# Fixtures: the discovery captures and the public root certificate.
{
    n=0
    entries=
    for file in "$root"/tests/data/*.hex "$root"/tests/data/gal-root.pem; do
        printf 'static const unsigned char fixture_%d[] = {\n' "$n"
        od -An -v -tu1 "$file" | sed 's/[0-9][0-9]*/&,/g'
        printf '};\n'
        entries="$entries{ \"tests/data/${file##*/}\", fixture_$n, sizeof(fixture_$n) },
"
        n=$((n + 1))
    done
    printf 'static const struct fixture fixtures[] = {\n%s};\n' "$entries"
} >"$build/fixtures.inc"

"$CLANG_BIN/llvm-dlltool" -m r4000 -d "$COREDLL_DEF" -l "$build/coredll.lib"

# compile OUTPUT_SUBDIR "FLAGS" SOURCE...: one object per source, in parallel.
compile() {
    out=$build/$1
    flags=$2
    shift 2
    mkdir -p "$out"
    # The child shell expands its own environment and positional argument.
    # shellcheck disable=SC2016
    printf '%s\0' "$@" | CC="$CLANG_BIN/clang" OUT="$out" FLAGS="$flags" \
        BUILD="$build" ROOT="$root" HARNESS="$harness" MBED="$MBEDTLS_SOURCE" \
        xargs -0 -n 1 -P "$jobs" sh -c '
            exec "$CC" -target mipsel-pc-wince6.0-gnu -march=mips2 -Os -std=c11 \
                -ffreestanding -nostdlibinc -ffunction-sections -fdata-sections \
                -DMBEDTLS_CONFIG_FILE="\"rtaa_wince_mbedtls.h\"" \
                -DTF_PSA_CRYPTO_CONFIG_FILE="\"rtaa_wince_psa_crypto.h\"" \
                -I"$HARNESS/include" -I"$ROOT/config" -I"$MBED/include" -I"$MBED/library" \
                -I"$MBED/tf-psa-crypto/include" -I"$MBED/tf-psa-crypto/drivers/builtin/include" \
                -I"$MBED/tf-psa-crypto/drivers/builtin/src" -I"$MBED/tf-psa-crypto/core" \
                -I"$MBED/tf-psa-crypto/dispatch" -I"$MBED/tf-psa-crypto/platform" \
                -I"$MBED/tf-psa-crypto/utilities" -I"$MBED/tf-psa-crypto/extras" \
                -I"$BUILD" $FLAGS -c "$1" -o "$OUT/${1##*/}.obj"
        ' compile
}

# FLAGS is split on spaces, so paths used in it go through relative names.
cd "$root"
warnings="-Wall -Wextra -Wpedantic -Werror"
sdk_flags="$warnings -Iinclude -Igenerated -Ithird_party/nanopb -Isrc -Itests"
if [ "$backend" = bearssl ]; then
    case $BEARSSL_SOURCE in *[[:space:]]*) echo "BEARSSL_SOURCE must not contain spaces" >&2; exit 2 ;; esac
    bear_flags="-DBR_USE_WIN32_RAND=0 -DBR_USE_WIN32_TIME=0 -DBR_USE_URANDOM=0 -DBR_USE_UNIX_TIME=0"
    bear_flags="$bear_flags -DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0 -I$BEARSSL_SOURCE/inc"
    sdk_flags="$sdk_flags $bear_flags"
fi

compile crt "-fno-builtin $warnings" "$harness/crt.c"
compile mbedtls "" "$MBEDTLS_SOURCE"/library/*.c
tfpsa=$MBEDTLS_SOURCE/tf-psa-crypto
compile tfpsa "" "$tfpsa"/core/*.c "$tfpsa"/platform/*.c "$tfpsa"/utilities/*.c \
    "$tfpsa"/extras/*.c "$tfpsa"/drivers/builtin/src/*.c
libraries="$build/mbedtls/*.obj $build/tfpsa/*.obj"
if [ "$backend" = bearssl ]; then
    list=$build/bearssl.list
    find "$BEARSSL_SOURCE/src" -name '*.c' | sort >"$list"
    # shellcheck disable=SC2046
    compile bearssl "$bear_flags -I$BEARSSL_SOURCE/src" $(cat "$list")
    libraries="$libraries $build/bearssl/*.obj"
fi

sources="src/tls_$backend.c generated/aap.pb.c third_party/nanopb/pb_common.c
third_party/nanopb/pb_encode.c third_party/nanopb/pb_decode.c"
for file in src/*.c; do
    case $file in src/tls_*.c) ;; *) sources="$sources $file" ;; esac
done
# shellcheck disable=SC2086
compile sdk "$sdk_flags" $sources

link() {
    program=$1
    shift
    # shellcheck disable=SC2068
    "$CLANG_BIN/lld-link" /entry:main /subsystem:windowsce,6.00 /nodefaultlib /opt:ref \
        "/out:$build/$program.exe" "$build"/crt/*.obj $@ "$build/coredll.lib"
}

run() {
    echo "== $1 ($backend) =="
    timeout 600 "$QEMU" "$CERUN" "$build/$1.exe"
}

compile selftest "$warnings" "$harness/selftest.c"
link selftest "$build"/selftest/*.obj
run selftest

compile psa_entropy "$warnings" "$harness/psa_entropy.c"
# shellcheck disable=SC2086
link psa_entropy "$build"/psa_entropy/*.obj $libraries
run psa_entropy

for name in "$@"; do
    flags=$sdk_flags
    case $backend:$name in
    bearssl:tls | bearssl:receiver) flags="$flags -DRTAA_TEST_BEARSSL" ;;
    esac
    compile "test_$name" "$flags" "tests/test_$name.c"
    # shellcheck disable=SC2086
    link "test_$name" "$build/test_$name"/*.obj "$build"/sdk/*.obj $libraries
    run "test_$name"
done
echo "all Windows CE MIPS II tests passed ($backend)"
