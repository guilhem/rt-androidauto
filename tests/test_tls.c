/* SPDX-License-Identifier: GPL-3.0-only */
#include "peer.h"
#include <stdio.h>
static size_t read_ca(uint8_t *buffer, size_t capacity)
{
    FILE *file = fopen("tests/data/gal-root.pem", "rb");
    assert(file);
    size_t size = fread(buffer, 1, capacity, file);
    assert(!ferror(file) && feof(file));
    fclose(file);
    assert(size && size < capacity);
    buffer[size] = 0;
    return size + 1;
}
#ifndef RTAA_TEST_BEARSSL
static int refused_random(void *ctx, uint8_t *data, size_t size)
{
    (void)ctx;
    (void)data;
    (void)size;
    assert(!"Mbed TLS must not accept a caller RNG");
    return -1;
}
#endif
static void test_trust_policies(void)
{
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    peer_init(s);
    uint8_t ca[4096];
    size_t ca_size = read_ca(ca, sizeof(ca));
    rtaa_tls_config c = tls_config(s);
    c.trust_policy = RTAA_TLS_ANDROID_AUTO_CA;
    c.ca = ca;
    c.ca_size = ca_size;
    c.peer_fingerprint = NULL;
    c.peer_ctx = NULL;
    rtaa_tls *tls = NULL;
    assert(!rtaa_tls_create(&c, &tls));
    rtaa_tls_destroy(tls);

    /* The final PEM line need not have a trailing newline. */
    uint8_t identity[sizeof(test_client_pem) - 1];
    memcpy(identity, test_client_pem, sizeof(identity));
    identity[sizeof(identity) - 1] = 0;
    c.certificate = identity;
    c.certificate_size = sizeof(identity);
    assert(!rtaa_tls_create(&c, &tls));
    rtaa_tls_destroy(tls);

    /* A second CA must never extend trust beyond the pinned GAL root. */
    assert(ca_size + sizeof(test_ca_pem) <= sizeof(ca));
    memcpy(ca + ca_size - 1, test_ca_pem, sizeof(test_ca_pem));
    c.ca_size = ca_size - 1 + sizeof(test_ca_pem);
    assert(rtaa_tls_create(&c, &tls) == RTAA_ESECURITY && !tls);
    ca[ca_size - 1] = 0;

    c.ca = (const uint8_t *)test_ca_pem;
    c.ca_size = sizeof(test_ca_pem);
    assert(rtaa_tls_create(&c, &tls) == RTAA_ESECURITY && !tls);

    c = tls_config(s);
    c.trust_policy = RTAA_TLS_CA_HOSTNAME;
    c.ca = ca;
    c.ca_size = ca_size;
    c.hostname = NULL;
    assert(rtaa_tls_create(&c, &tls) == RTAA_EINVAL && !tls);

    c = tls_config(s);
    c.trust_policy = RTAA_TLS_CERT_PINNING;
    c.ca = ca;
    c.ca_size = ca_size;
    assert(!rtaa_tls_create(&c, &tls));
    rtaa_tls_destroy(tls);

    c = tls_config(s);
#ifdef RTAA_TEST_BEARSSL
    c.random = NULL;
    assert(rtaa_tls_create(&c, &tls) == RTAA_EINVAL && !tls);
#else
    c.random = refused_random;
    assert(rtaa_tls_create(&c, &tls) == RTAA_EINVAL && !tls);
    c.random = NULL;
    c.random_ctx = s;
    assert(rtaa_tls_create(&c, &tls) == RTAA_EINVAL && !tls);
#endif
    peer_free(s);
    free(s);
}
static void exchange(rtaa_tls *t, peer *s)
{
    uint8_t out[RTAA_FRAME_MAX];
    size_t n;
    assert(!rtaa_tls_output(t, out, sizeof(out), &n));
    if (n)
        peer_ingest(s, out, n);
    peer_step(s);
    if (s->output_size)
    {
        /* Arbitrary splits at the TLS byte-stream boundary. */
        for (size_t i = 0; i < s->output_size; ++i)
            assert(!rtaa_tls_ingest(t, s->output + i, 1));
        s->output_size = 0;
    }
}
static int handshake(rtaa_tls *t, peer *s)
{
    int rc = RTAA_AGAIN;
    for (unsigned i = 0; i < 30 && rc == RTAA_AGAIN; ++i)
    {
        rc = rtaa_tls_handshake(t);
        if (rc >= 0)
            exchange(t, s);
    }
    return rc;
}
/* Consumes the server: initialise a fresh one for every call. */
static void expect_handshake(peer *s, const rtaa_tls_config *c, int expected)
{
    rtaa_tls *t;
    assert(!rtaa_tls_create(c, &t));
    assert(handshake(t, s) == expected);
    assert(rtaa_tls_ready(t) == (expected == RTAA_OK));
    if (expected == RTAA_OK)
        assert(s->ready && !mbedtls_ssl_get_verify_result(&s->ssl));
    else
    {
        assert(rtaa_tls_encrypt(t, (const uint8_t *)"x", 1) == RTAA_ESTATE);
        /* A rejection always reports why, even without the peer fields. */
        rtaa_tls_diagnostics diagnostics;
        assert(!rtaa_tls_get_diagnostics(t, &diagnostics));
        assert(diagnostics.verify_flags && diagnostics.verify_flags != UINT32_MAX);
    }
    rtaa_tls_destroy(t);
    peer_free(s);
}
static void test_identity(void)
{
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    uint8_t ca[4096];
    size_t ca_size = read_ca(ca, sizeof(ca));
    rtaa_tls_config c;

    /* CA and hostname: accepted name, wrong name, untrusted CA. */
    peer_init(s);
    c = tls_config(s);
    c.trust_policy = RTAA_TLS_CA_HOSTNAME;
    c.peer_fingerprint = NULL;
    c.hostname = "localhost";
    expect_handshake(s, &c, RTAA_OK);

    peer_init(s);
    c.hostname = "wrong.invalid";
    expect_handshake(s, &c, RTAA_ESECURITY);

    peer_init(s);
    c.hostname = "localhost";
    c.ca = ca;
    c.ca_size = ca_size;
    expect_handshake(s, &c, RTAA_ESECURITY);

    /* A matching pin does not replace chain validation. */
    peer_init(s);
    c = tls_config(s);
    c.ca = ca;
    c.ca_size = ca_size;
    expect_handshake(s, &c, RTAA_ESECURITY);

    /* The GAL profile rejects a chain outside the Google Automotive Link root. */
    peer_init(s);
    c = tls_config(s);
    c.trust_policy = RTAA_TLS_ANDROID_AUTO_CA;
    c.ca = ca;
    c.ca_size = ca_size;
    c.peer_fingerprint = NULL;
    expect_handshake(s, &c, RTAA_ESECURITY);

    /* Legacy pin only (CA_HOSTNAME without CA and hostname). */
    for (unsigned wrong = 0; wrong < 2; ++wrong)
    {
        peer_init(s);
        c = tls_config(s);
        c.trust_policy = RTAA_TLS_CA_HOSTNAME;
        c.ca = NULL;
        c.ca_size = 0;
        s->hash[0] ^= (uint8_t)wrong;
        expect_handshake(s, &c, wrong ? RTAA_ESECURITY : RTAA_OK);
    }

    /* The client private key must belong to the client certificate. */
    peer_init(s);
    c = tls_config(s);
    c.private_key = (const uint8_t *)test_server_key;
    c.private_key_size = sizeof(test_server_key);
    rtaa_tls *t = NULL;
    assert(rtaa_tls_create(&c, &t) == RTAA_ESECURITY && !t);
    peer_free(s);
    free(s);
}
static void test_rejected_server(const char *cert, bool expired, bool future)
{
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    peer_init(s);
    mbedtls_x509_crt_free(&s->cert);
    mbedtls_x509_crt_init(&s->cert);
    assert(!mbedtls_x509_crt_parse(&s->cert, (const uint8_t *)cert, strlen(cert) + 1));
    rtaa_tls_config c = tls_config(s);
    c.trust_policy = RTAA_TLS_CA_HOSTNAME;
    c.peer_fingerprint = NULL;
    c.hostname = "localhost";
    rtaa_tls *t;
    assert(!rtaa_tls_create(&c, &t));
    assert(handshake(t, s) == RTAA_ESECURITY && !rtaa_tls_ready(t));
    rtaa_tls_diagnostics diagnostics;
    assert(!rtaa_tls_get_diagnostics(t, &diagnostics));
    assert(rtaa_tls_expired(&diagnostics) == expired);
    assert(rtaa_tls_not_yet_valid(&diagnostics) == future);
    rtaa_tls_destroy(t);
    peer_free(s);
    free(s);
}
/* The GAL profile offers only forward-secret AEAD suites, including every one built in. */
static void test_gal_ciphersuites(void)
{
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    peer_init(s);
    uint8_t ca[4096];
    size_t ca_size = read_ca(ca, sizeof(ca));
    rtaa_tls_config c = tls_config(s);
    c.trust_policy = RTAA_TLS_ANDROID_AUTO_CA;
    c.ca = ca;
    c.ca_size = ca_size;
    c.peer_fingerprint = NULL;
    rtaa_tls *t;
    assert(!rtaa_tls_create(&c, &t));
    assert(rtaa_tls_handshake(t) == RTAA_AGAIN);
    uint8_t hello[RTAA_FRAME_MAX];
    size_t n;
    assert(!rtaa_tls_output(t, hello, sizeof(hello), &n));
    /* record(5) handshake(4) version(2) random(32) session_id(1+len) suites(2+len) */
    assert(n > 44 && hello[0] == 22 && hello[5] == 1);
    size_t at = 44u + hello[43];
    assert(at + 2 <= n);
    size_t end = at + 2 + ((size_t)hello[at] << 8 | hello[at + 1]);
    assert(end <= n);
    bool gcm = false, chacha = false;
    for (at += 2; at + 1 < end; at += 2)
    {
        unsigned suite = (unsigned)hello[at] << 8 | hello[at + 1];
        if (suite == 0xc02b || suite == 0xc02c || suite == 0xc02f || suite == 0xc030)
            gcm = true;
        else if (suite == 0xcca8 || suite == 0xcca9)
            chacha = true;
        else
            assert(suite == 0x00ff); /* renegotiation_info signalling value */
    }
#if defined(PSA_WANT_ALG_GCM)
    assert(gcm);
#endif
#if defined(PSA_WANT_ALG_CHACHA20_POLY1305)
    assert(chacha);
#endif
    rtaa_tls_destroy(t);
    peer_free(s);
    free(s);
}
#if defined(PSA_WANT_ALG_CHACHA20_POLY1305)
static void test_chacha_handshake(void)
{
    static const int suites[] = { MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, 0 };
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    peer_init(s);
    mbedtls_ssl_conf_ciphersuites(&s->conf, suites);
    rtaa_tls_config c = tls_config(s);
    expect_handshake(s, &c, RTAA_OK);
    free(s);
}
#endif
static void run(bool wrong_pin)
{
    peer *s = calloc(1, sizeof(*s));
    assert(s);
    peer_init(s);
    rtaa_tls_config c = tls_config(s);
    if (wrong_pin)
        s->hash[0] ^= 1;
    rtaa_tls *t;
    assert(!rtaa_tls_create(&c, &t));
    int rc = handshake(t, s);
    if (wrong_pin)
    {
        assert(rc == RTAA_ESECURITY);
        assert(!rtaa_tls_ready(t));
    }
    else
    {
        if (rc || !rtaa_tls_ready(t) || !s->ready)
        {
            rtaa_tls_diagnostics diagnostics;
            assert(!rtaa_tls_get_diagnostics(t, &diagnostics));
            fprintf(stderr, "TLS handshake rc=%d error=%d verify=0x%08x peer=%s issuer=%s\n", rc,
                    diagnostics.error_code, diagnostics.verify_flags, diagnostics.peer_subject,
                    diagnostics.peer_issuer);
        }
        assert(!rc && rtaa_tls_ready(t) && s->ready);
        assert(!strcmp(mbedtls_ssl_get_version(&s->ssl), "TLSv1.2"));
        const uint8_t text[] = "real TLS application data";
        assert(!rtaa_tls_encrypt(t, text, sizeof(text)));
        uint8_t out[RTAA_FRAME_MAX];
        size_t n;
        assert(!rtaa_tls_output(t, out, sizeof(out), &n));
        peer_ingest(s, out, n);
        int got = mbedtls_ssl_read(&s->ssl, out, sizeof(out));
        assert(got == sizeof(text) && !memcmp(out, text, sizeof(text)));
        assert(mbedtls_ssl_write(&s->ssl, text, sizeof(text)) == sizeof(text));
        assert(!rtaa_tls_ingest(t, s->output, s->output_size));
        s->output_size = 0;
        assert(!rtaa_tls_decrypt(t, out, sizeof(out), &n) && n == sizeof(text) &&
               !memcmp(out, text, n));
        assert(mbedtls_ssl_write(&s->ssl, text, sizeof(text)) == sizeof(text));
        s->output[s->output_size - 1] ^= 1;
        assert(!rtaa_tls_ingest(t, s->output, s->output_size));
        assert(rtaa_tls_decrypt(t, out, sizeof(out), &n) == RTAA_ESECURITY);
    }
    rtaa_tls_destroy(t);
    peer_free(s);
    free(s);
}
int main(void)
{
    run(false);
    run(true);
    test_trust_policies();
    test_identity();
    test_gal_ciphersuites();
    test_rejected_server(test_sha1_server_pem, false, false);
    test_rejected_server(test_expired_server_pem, true, false);
    test_rejected_server(test_future_server_pem, false, true);
#if defined(PSA_WANT_ALG_CHACHA20_POLY1305)
    test_chacha_handshake();
#endif
    rtaa_tls *t = (rtaa_tls *)(uintptr_t)1;
    assert(rtaa_tls_create(NULL, &t) == RTAA_EINVAL && !t);
    printf("TLS: PASS; wrapper storage=%zu bytes\n", rtaa_tls_storage_size());
    return 0;
}
