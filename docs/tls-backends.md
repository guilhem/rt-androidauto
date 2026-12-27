# TLS configuration for firmware developers

The default backend uses [Mbed TLS 4.1 LTS](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-4.1.2/BRANCHES.md)
and TF-PSA-Crypto 1.1. Android Auto sessions still negotiate TLS 1.2.
The SDK selects one client implementation at build time. There is no runtime fallback.

## Migrate an existing application

1. Rebuild the SDK and the application against one matching set of Mbed TLS 4.1
   headers, libraries and configuration files. The [build instructions](../README.md)
   use the official 4.1.2 archive including TF-PSA-Crypto 1.1.2.
   Remove old build directories from the search path. The earlier 2.28 and 3.6
   adapters are no longer compiled.
2. With Mbed TLS, set both `rtaa_tls_config.random` and `random_ctx` to
   `NULL` or leave them zero-initialized. A non-null value returns
   `RTAA_EINVAL`. Configure entropy at the PSA platform level instead.
3. Supply a working UTC clock, a matching client certificate and unencrypted
   private key, and a trust policy. Keep the terminating NUL in PEM lengths.
   See [the API contract](../include/rtaa/tls.h) for buffer lifetimes.
4. Serialize PSA and Mbed TLS calls across users of the process unless the
   platform provides a thread-safe configuration. The SDK calls
   `psa_crypto_init()` before parsing credentials. Initialization failure
   returns `RTAA_ESECURITY`. Session destruction leaves PSA available to
   other users. Only the host can decide when all users have finished.

A system installation must expose the Mbed TLS CMake package. Use
`CMAKE_PREFIX_PATH` for a nonstandard prefix. A firmware that builds Mbed TLS
itself can pass `RTAA_MBEDTLS_TARGET` as described in [Porting](porting.md).
The RT-Thread SCons package expects the same 4.1 headers and configuration.

## Build the embedded client

For an archive without sockets, filesystem access or a TLS server, run
the following with `MBEDTLS_SOURCE` pointing at the extracted release.

```sh
cmake -S . -B build/embedded -DRTAA_MBEDTLS_SOURCE="$MBEDTLS_SOURCE" \
  -DRTAA_EMBEDDED_TLS_CONFIG=ON -DRTAA_TESTS=OFF
cmake --build build/embedded -j4
```

The [TLS profile](../config/rtaa_mbedtls.h) and
[PSA profile](../config/rtaa_psa_crypto.h) work together. They enable
certificate date checks, ECDHE, AES-GCM and ChaCha20-Poly1305. The platform
must implement `mbedtls_platform_get_entropy` as declared in
`mbedtls/platform.h` from TF-PSA-Crypto. Supply full-entropy bytes and
report the true bit count. Fail the request if the source cannot deliver.
The embedded archive intentionally leaves this symbol unresolved until
the product links it. The default desktop profile uses OS entropy.

Use `rtaa_tls_storage_size()` for session storage on the target ABI. Add
the allocations made by Mbed TLS and PSA, plus the worker stack. The
receiver's memory limit covers only the SDK-owned allocations.

## Verify the phone

- CA and hostname mode requires a nonempty expected name.
- CA plus pin mode requires a valid chain and a matching SHA-256 digest
  of the complete DER leaf certificate.
- The Android Auto policy accepts a single Google Automotive Link (GAL)
  root with the expected digest. It checks the chain and the subject and
  issuer organizations. PSA must recognize the root's SHA-1 self-signature.
  The default X.509 profile still rejects SHA-1 signatures from peers.
- Avoid the legacy callback-only configuration. Omitting both the CA and
  hostname while supplying a pin callback delegates trust to that callback.

On rejection, inspect the verification flags. Mbed TLS can discard the
peer certificate before diagnostics are read, leaving names and hashes empty.
Test the actual head-unit identity before deployment. An older client
certificate using a timezone offset such as `-0700` may fail date parsing.

## Optional BearSSL client

[BearSSL 0.6](https://bearssl.org/) requires a secure session random callback.
Supply one RSA identity, one CA for chain verification and an unencrypted
PKCS#1 or PKCS#8 key. Each DER object including the peer leaf must fit in
8192 bytes and the CA subject in 1024 bytes. CA modes call `time(NULL)`
at creation and require a positive Unix timestamp representable in 32 unsigned
bits. One allocation holds the session and its TLS buffers.

With tests off the BearSSL build needs no Mbed TLS. With tests on, both
backends use a simulated Mbed TLS 4.1 phone. The [Windows CE MIPS harness](../tests/wince/testing.md)
adds server support, a fixed clock and synthetic entropy for emulation only.
The tests exercise a public GAL root with an unrelated chain. A successful
GAL handshake still needs a genuine peer.
