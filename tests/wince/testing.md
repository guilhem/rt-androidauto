# Testing the portable SDK as Windows CE MIPS II programs

`run.sh` compiles the upstream portable tests into Windows CE 6 PE executables
(little-endian MIPS II) and runs them on Linux with `qemu-mipsel` and
`cerun`. Use it to catch compiler, ABI, C library and word-size problems
before trying a change on a head unit. No Windows CE sysroot is needed.

## Prerequisites

| Variable | Value |
|---|---|
| `CLANG_BIN` | Directory with `clang`, `llvm-dlltool` and `lld-link` from a Clang that targets `mipsel-pc-wince6.0-gnu` (Clang Retro) |
| `COREDLL_DEF` | `defs/coredll.def` from [wince-sdk](https://github.com/clang-retro/wince-sdk) |
| `QEMU` | `qemu-mipsel` (user mode) |
| `CERUN` | `cerun` built for `mipsel` with `tests/cerun/build-cerun.sh` from wince-sdk |
| `MBEDTLS_SOURCE` | Mbed TLS source tree (2.28.10 and 3.6.8 are the versions tried) |
| `TLS_BACKEND` | Optional: `mbedtls` (default) or `bearssl` |
| `BEARSSL_SOURCE` | BearSSL 0.6 source tree, for `TLS_BACKEND=bearssl` |
| `BUILD_DIR` | Optional directory that keeps the build outputs |

The host also needs a POSIX shell, `od`, `sed`, `find`, `xargs` with `-0` and
`-P`, `mktemp` and `timeout`.

## Run

From the repository root:

```sh
export CLANG_BIN=/path/to/clang-retro/bin
export COREDLL_DEF=/path/to/wince-sdk/defs/coredll.def
export QEMU=/path/to/qemu-mipsel
export CERUN=/path/to/cerun
export MBEDTLS_SOURCE=/path/to/mbedtls
sh tests/wince/run.sh
```

For the BearSSL client:

```sh
TLS_BACKEND=bearssl BEARSSL_SOURCE=/path/to/BearSSL sh tests/wince/run.sh
```

The script runs `test_tls` and `test_receiver`. Name other portable tests to
run them instead:

```sh
sh tests/wince/run.sh tls receiver core protobuf wireless
```

A successful run ends with
`all Windows CE MIPS II tests passed (<backend>)` and exits with status 0.
Test output goes to standard error. cerun may warn that it cannot map the kernel
data page at `0x5000`; these tests pass without it.

With `BUILD_DIR` set, each run creates a new `<backend>.XXXXXX` subdirectory,
prints its path and keeps it. Without it, the script builds under `TMPDIR` and
removes its directory on exit.

## What the build contains

- The SDK sources with `src/tls_<backend>.c`, the generated protobuf code and
  nanopb, built with `-Wall -Wextra -Wpedantic -Werror`.
- Mbed TLS with `config/rtaa_mbedtls.h` plus the options of the simulated phone,
  which is a TLS server (`include/rtaa_wince_mbedtls.h`). Both backends need
  Mbed TLS for that peer.
- A minimal test runtime (`crt.c` and `include/`) on top of `coredll.dll`:
  process heap, strings, formatting, 64-bit division, and the files of
  `tests/data` that the tests read, held in memory. `selftest.c` checks it
  before the SDK tests run.

## Limits

- **The runtime is test scaffolding.** A product needs its own complete runtime.
- **Entropy is synthetic and predictable.** Never reuse `mbedtls_hardware_poll`
  from `crt.c` outside these tests.
- **The clock is fixed** at 2026-01-01T00:00:00Z. Certificate dates are checked
  against it, including expired and future server certificates, but the clock of a device
  is not exercised.
- cerun is a partial CoreDLL loader and runs one thread. A pass says nothing
  about a real Windows CE kernel, USB, video, audio, timing or a phone.
