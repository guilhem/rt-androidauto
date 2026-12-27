# Choosing a TLS backend

Use **Mbed TLS 3.6** for the current port. Its X.509 API already exposes the
issuer, subject, validity and key checks needed by Android Auto. Plan a move to
[4.1 LTS](https://github.com/Mbed-TLS/mbedtls/blob/mbedtls-4.1.2/BRANCHES.md)
before [3.6 support ends on 28 March 2027](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8).
4.1 has support through March 2029. It requires a separate PSA Crypto migration.
The 4.1.2 headers lack the old SHA-256 interface used by the adapter and the test peer.
2.28.10 is a regression baseline for existing products.

[BearSSL 0.6](https://bearssl.org/) is an experimental option for products
that need a single fixed-size TLS allocation. Upstream describes it as beta.
The adapter must maintain extra DER parsing for local identity checks,
Android Auto organization fields and diagnostics. BearSSL verifies the chain.
Keep the same authentication tests for both backends when updating either.

## Build and provision

Follow the [build instructions](../README.md). CMake selects one implementation
of [rtaa/tls.h](../include/rtaa/tls.h) at compile time. The RT-Thread SCons
package continues to use Mbed TLS. There is no runtime fallback.

- Use a secure random callback, a matching client key and certificate, and a
  trusted UTC clock. Keep test credentials out of products.
- With BearSSL, supply one RSA client certificate, an unencrypted RSA key
  (PKCS#1 or PKCS#8), and one CA for chain verification. Use DER or NUL-terminated
  PEM. The DER limit is 8192 bytes per object, including the peer leaf. The CA
  subject must fit in 1024 bytes. CA modes call `time(NULL)` during creation
  and require a positive Unix timestamp representable in 32 unsigned bits.
- Mbed TLS date checks require `MBEDTLS_HAVE_TIME_DATE`. The client-only
  `RTAA_EMBEDDED_TLS_CONFIG` profile omits them and requires `RTAA_TESTS=OFF`.
  Use a platform configuration with date checks for a product. The
  [CE test configuration](../tests/wince/include/rtaa_wince_mbedtls.h)
  enables them against a fixed clock.
- For Android Auto, provide the single Google Automotive Link root. Both
  implementations check its digest, the chain and the leaf's subject and
  issuer organizations. CA plus pin requires both checks. Avoid the legacy
  pin-only configuration, which delegates authentication to the callback.
- With `RTAA_TESTS=ON`, supply Mbed TLS for the simulated phone even when
  testing BearSSL. A BearSSL production build with tests off uses no Mbed TLS.

## Windows CE MIPS II evidence

The [emulation harness](../tests/wince/testing.md) runs PE programs under
QEMU and cerun. Both clients passed core, protobuf, wireless, TLS and receiver
tests with a simulated Mbed TLS 3.6.8 phone. Tests exercise mutual TLS 1.2,
encrypted data, tampered records, wrong names, untrusted roots, pin failures
and certificate dates. The public GAL root is tested with an unrelated chain.
A successful GAL handshake still requires a genuine peer.

A separate probe used a synthetic, signed client certificate with a
`-0700` offset in its UTCTime field. Mbed TLS 3.6.8 rejected it at creation
(`RTAA_ESECURITY`). BearSSL loaded the matching client key and certificate
without interpreting the local validity field. This only tests local loading.
It does not establish that a phone will accept such a certificate. Prefer a
conforming, provisioned identity.

An exploratory run counted requested client heap bytes during a TLS 1.2
ECDHE-RSA ChaCha20-Poly1305 exchange. It excludes the simulated peer, receiver,
allocator bookkeeping and stack. These figures are observations for the test
profile, not product memory limits.

| Client | Session object | Peak during handshake | Connected |
|---|---:|---:|---:|
| Mbed TLS 3.6.8 | 74,948 | 121,046 | 114,402 |
| BearSSL 0.6 | 134,816 | 134,816 | 134,816 |

The SDK memory limit accounts for the session object. Reserve additional
space for Mbed TLS allocations. Measure actual stack and heap on the target.
The harness uses synthetic entropy, a fixed clock and partial CoreDLL emulation.
It cannot validate USB, hardware codecs, phone compatibility or device timing.
