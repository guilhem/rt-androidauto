/* SPDX-License-Identifier: GPL-3.0-only */
#include "tls_policy.h"
#include <bearssl.h>
#include <limits.h>
#include <string.h>
#include <time.h>

#define QUEUE_SIZE (2u * RTAA_FRAME_MAX)
#define CERT_MAX   8192u
#define FUTURE     0x100u

/* The first field is the X.509 callback context. All persistent credential
 * storage belongs to this session, including the anchor's decoded key. */
struct rtaa_tls
{
    const br_x509_class *vtable;
    br_x509_minimal_context verifier;
    br_x509_decoder_context decoder; /* CA and legacy pin modes are mutually exclusive. */
    br_x509_trust_anchor anchor;
    unsigned char dn[1024];
    br_ssl_client_context client;
    br_skey_decoder_context key;
    br_x509_certificate identity;
    uint8_t cert[CERT_MAX], leaf[CERT_MAX];
    size_t leaf_size;
    bool first, legacy_pin, failed, ready;
    uint32_t now;
    rtaa_tls_config config;
    rtaa_tls_diagnostics info;
    uint8_t io[BR_SSL_BUFSIZE_BIDI], input[QUEUE_SIZE], output[QUEUE_SIZE];
    size_t input_size, output_size;
};

void rtaa_secure_clear(void *data, size_t size)
{
    volatile uint8_t *p = data;
    if (p)
        while (size--) *p++ = 0;
}
size_t rtaa_tls_storage_size(void)
{
    return sizeof(rtaa_tls);
}
bool rtaa_tls_expired(const rtaa_tls_diagnostics *info)
{
    return info && info->verify_flags == BR_ERR_X509_EXPIRED;
}
bool rtaa_tls_not_yet_valid(const rtaa_tls_diagnostics *info)
{
    return info && info->verify_flags == FUTURE;
}

typedef struct
{
    uint8_t *p;
    size_t n;
} span;

static void collect(void *ctx, const void *buf, size_t n)
{
    span *out = ctx;
    if (!out->p || n > out->n)
    {
        out->n = 0;
        out->p = NULL;
        return;
    }
    if (n)
        memcpy(out->p, buf, n);
    out->p += n;
    out->n -= n;
}

/* One DER object or one explicitly labelled PEM object per input. */
static size_t decode(uint8_t *out, const uint8_t *src, size_t n, bool key)
{
    if (!n)
        return 0;
    if (*src == 0x30)
    {
        if (n > CERT_MAX)
            return 0;
        memcpy(out, src, n);
        return n;
    }
    if (src[n - 1] != 0 || n > 2 * CERT_MAX)
        return 0;
    br_pem_decoder_context pem;
    br_pem_decoder_init(&pem);
    span dst = { out, CERT_MAX };
    bool begun = false;
    --n;
    while (n)
    {
        size_t used = br_pem_decoder_push(&pem, src, n);
        if (!used || !dst.p)
            return 0;
        src += used;
        n -= used;
        int event = br_pem_decoder_event(&pem);
        /* BearSSL needs a line terminator to recognize the final END marker. */
        if (!event && !n && begun && src[-1] != '\n')
        {
            br_pem_decoder_push(&pem, "\n", 1);
            event = br_pem_decoder_event(&pem);
        }
        if (event == BR_PEM_BEGIN_OBJ && !begun)
        {
            const char *label = br_pem_decoder_name(&pem);
            /* BearSSL 0.6 keeps trailing hyphens on CRLF input. */
            if (key ? (strcmp(label, "PRIVATE KEY") && strcmp(label, "RSA PRIVATE KEY") &&
                       strcmp(label, "PRIVATE KEY-----") && strcmp(label, "RSA PRIVATE KEY-----"))
                    : (strcmp(label, "CERTIFICATE") && strcmp(label, "CERTIFICATE-----")))
                return 0;
            begun = true;
            br_pem_decoder_setdest(&pem, collect, &dst);
        }
        else if (event == BR_PEM_END_OBJ && begun)
        {
            while (n && (*src == '\r' || *src == '\n' || *src == ' ' || *src == '\t'))
            {
                ++src;
                --n;
            }
            return n ? 0 : CERT_MAX - dst.n;
        }
        else if (event)
            return 0;
    }
    return 0;
}

/* Bounded views into DER. BearSSL validates the peer chain. These views
 * expose issuer attributes and the head unit's SubjectPublicKeyInfo. */
static bool take(span *in, unsigned tag, span *out)
{
    if (in->n < 2 || in->p[0] != tag)
        return false;
    size_t len = in->p[1], header = 2;
    if (len >= 128)
    {
        unsigned count = (unsigned)len - 128;
        if (!count || count > 2 || in->n < 2 + count || !in->p[2])
            return false;
        len = 0;
        while (count--) len = len * 256 + in->p[header++];
        if (len < 128)
            return false;
    }
    if (len > in->n - header)
        return false;
    if (out)
        *out = (span){ in->p + header, len };
    in->p += header + len;
    in->n -= header + len;
    return true;
}
typedef struct
{
    span issuer, validity, subject, spki;
} fields;
static bool certificate(span raw, fields *f)
{
    span seq, tbs;
    if (!take(&raw, 0x30, &seq) || raw.n || !take(&seq, 0x30, &tbs) ||
        !take(&seq, 0x30, NULL) || !take(&seq, 3, NULL) || seq.n)
        return false;
    if (tbs.n && tbs.p[0] == 0xa0 && !take(&tbs, 0xa0, NULL))
        return false;
    return take(&tbs, 2, NULL) && take(&tbs, 0x30, NULL) &&
           take(&tbs, 0x30, &f->issuer) && take(&tbs, 0x30, &f->validity) &&
           take(&tbs, 0x30, &f->subject) && take(&tbs, 0x30, &f->spki);
}

static void sha256(const void *p, size_t n, uint8_t out[32])
{
    br_sha256_context h;
    br_sha256_init(&h);
    br_sha256_update(&h, p, n);
    br_sha256_out(&h, out);
}

/* Check possession with BearSSL's RSA operations. Keep the local DER
 * untouched, even when its validity uses a legacy timezone offset. */
static bool matches_identity(rtaa_tls *t, const br_rsa_private_key *sk)
{
    static const uint8_t rsa_oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1 };
    fields f;
    span alg, oid, bits, rsa, n, e;
    if (!sk || !certificate((span){ t->cert, t->identity.data_len }, &f) ||
        !take(&f.spki, 0x30, &alg) || !take(&alg, 6, &oid) ||
        oid.n != sizeof(rsa_oid) || memcmp(oid.p, rsa_oid, oid.n) ||
        !take(&f.spki, 3, &bits) || f.spki.n || !bits.n || *bits.p)
        return false;
    ++bits.p;
    --bits.n;
    if (!take(&bits, 0x30, &rsa) || bits.n || !take(&rsa, 2, &n) ||
        !take(&rsa, 2, &e) || rsa.n || !n.n || !e.n)
        return false;
    if (!*n.p)
    {
        ++n.p;
        --n.n;
    }
    if (n.n < 128 || n.n > 512 || (sk->n_bitlen + 7u) / 8u != n.n)
        return false;
    br_rsa_public_key pk = { n.p, n.n, e.p, e.n };
    uint8_t digest[32], recovered[32], sig[512];
    sha256(t->cert, t->identity.data_len, digest);
    return br_rsa_pkcs1_sign_get_default()(BR_HASH_OID_SHA256, digest, sizeof digest, sk, sig) &&
           br_rsa_pkcs1_vrfy_get_default()(sig, n.n, BR_HASH_OID_SHA256, sizeof digest, &pk, recovered) &&
           !memcmp(digest, recovered, sizeof digest);
}

static bool load_anchor(rtaa_tls *t, const rtaa_tls_config *c)
{
    size_t n = decode(t->leaf, c->ca, c->ca_size, false);
    fields f;
    if (!n || !certificate((span){ t->leaf, n }, &f))
        return false;
    if (c->trust_policy == RTAA_TLS_ANDROID_AUTO_CA)
    {
        uint8_t hash[32];
        sha256(t->leaf, n, hash);
        if (memcmp(hash, gal_root_sha256, sizeof hash))
            return false;
    }
    span dn = { t->dn, sizeof t->dn };
    br_x509_decoder_context *dc = &t->decoder;
    br_x509_decoder_init(dc, collect, &dn);
    br_x509_decoder_push(dc, t->leaf, n);
    br_x509_pkey *pk = br_x509_decoder_get_pkey(dc);
    if (!pk || !dn.p || !br_x509_decoder_isCA(dc))
        return false;
    /* The verifier's minimum applies only to keys in the peer chain. */
    if (pk->key_type == BR_KEYTYPE_RSA && pk->key.rsa.nlen < 256)
        return false;
    t->anchor.dn.data = t->dn;
    t->anchor.dn.len = sizeof t->dn - dn.n;
    t->anchor.flags = BR_X509_TA_CA;
    t->anchor.pkey = *pk;
    return true;
}

static bool organization(span name, const char *required, char *out)
{
    bool found = false;
    while (name.n)
    {
        span set;
        if (!take(&name, 0x31, &set))
            return false;
        while (set.n)
        {
            span attr, oid, value;
            if (!take(&set, 0x30, &attr) || !take(&attr, 6, &oid))
                return false;
            if (oid.n != 3 || memcmp(oid.p, "\x55\x04\x0a", 3))
                continue;
            if (found || (!take(&attr, 12, &value) && !take(&attr, 19, &value)) ||
                attr.n || !value.n || value.n > 253)
                return false;
            if (required && (value.n != strlen(required) || memcmp(value.p, required, value.n)))
                return false;
            out[0] = 'O';
            out[1] = '=';
            memcpy(out + 2, value.p, value.n);
            out[2 + value.n] = 0;
            found = true;
        }
    }
    return found;
}
static void date_text(span *v, char *out)
{
    span s;
    char digits[14];
    if (take(v, 23, &s) && s.n == 13 && s.p[12] == 'Z')
    {
        memcpy(digits, s.p[0] >= '5' ? "19" : "20", 2);
        memcpy(digits + 2, s.p, 12);
    }
    else if (take(v, 24, &s) && s.n == 15 && s.p[14] == 'Z')
        memcpy(digits, s.p, 14);
    else
        return;
    const char *pattern = "####-##-##T##:##:##Z";
    for (unsigned i = 0, j = 0; pattern[i]; ++i) out[i] = pattern[i] == '#' ? digits[j++] : pattern[i];
}

/* BearSSL uses one code for both validity failures. Distinguish the
 * future leaf case for diagnostics only. Never change the trust decision. */
static bool starts_later(const char *iso, uint32_t now)
{
    if (!iso[0])
        return false;
    static const unsigned offsets[] = { 0, 5, 8, 11, 14, 17 };
    unsigned v[6] = { 0 };
    for (unsigned i = 0; i < 6; i++)
        for (unsigned j = 0; j < (i ? 2u : 4u); j++)
        {
            unsigned digit = (unsigned)(iso[offsets[i] + j] - '0');
            if (digit > 9)
                return false;
            v[i] = v[i] * 10 + digit;
        }
    if (v[0] < 1970 || !v[1] || v[1] > 12 || !v[2])
        return false;
    if (v[0] > 2106)
        return true;
    static const unsigned months[] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    unsigned days = months[v[1] - 1] + v[2] - 1;
    for (unsigned y = 1970; y <= v[0]; y++)
    {
        if (y < v[0])
            days += 365;
        if ((y < v[0] || v[1] > 2) && y % 4 == 0 && y != 2100)
            ++days;
    }
    unsigned seconds = v[3] * 3600 + v[4] * 60 + v[5];
    return days > now / 86400 || (days == now / 86400 && seconds > now % 86400);
}

static void begin_chain(const br_x509_class **ctx, const char *host)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    t->first = true;
    t->leaf_size = 0;
    if (!t->legacy_pin)
        t->verifier.vtable->start_chain(&t->verifier.vtable, host);
}
static void begin_cert(const br_x509_class **ctx, uint32_t n)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    if (t->first && n > sizeof t->leaf)
        t->failed = true;
    if (!t->legacy_pin)
        t->verifier.vtable->start_cert(&t->verifier.vtable, n);
}
static void append_cert(const br_x509_class **ctx, const unsigned char *p, size_t n)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    if (t->first && !t->failed)
    {
        if (n > sizeof t->leaf - t->leaf_size)
            t->failed = true;
        else
        {
            memcpy(t->leaf + t->leaf_size, p, n);
            t->leaf_size += n;
        }
    }
    if (!t->legacy_pin)
        t->verifier.vtable->append(&t->verifier.vtable, p, n);
}
static void end_cert(const br_x509_class **ctx)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    t->first = false;
    if (!t->legacy_pin)
        t->verifier.vtable->end_cert(&t->verifier.vtable);
}
static unsigned end_chain(const br_x509_class **ctx)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    rtaa_tls_diagnostics *d = &t->info;
    unsigned err = t->legacy_pin ? 0 : t->verifier.vtable->end_chain(&t->verifier.vtable);
    fields f;
    if (t->failed || !certificate((span){ t->leaf, t->leaf_size }, &f))
        return d->verify_flags = BR_ERR_X509_INVALID_VALUE;
    sha256(t->leaf, t->leaf_size, d->peer_sha256);
    date_text(&f.validity, d->peer_not_before);
    date_text(&f.validity, d->peer_not_after);
    bool gal = t->config.trust_policy == RTAA_TLS_ANDROID_AUTO_CA;
    bool subject = organization(f.subject, gal ? "CarService" : NULL, d->peer_subject);
    bool issuer = organization(f.issuer, gal ? "Google Automotive Link" : NULL, d->peer_issuer);
    if (!err && gal && (!subject || !issuer))
        err = BR_ERR_X509_NOT_TRUSTED;
    if (!err && t->config.peer_fingerprint &&
        t->config.peer_fingerprint(t->config.peer_ctx, d->peer_sha256))
        err = BR_ERR_X509_NOT_TRUSTED;
    if (!err && t->legacy_pin)
    {
        br_x509_decoder_init(&t->decoder, NULL, NULL);
        br_x509_decoder_push(&t->decoder, t->leaf, t->leaf_size);
        err = br_x509_decoder_last_error(&t->decoder);
    }
    d->verify_flags = err == BR_ERR_X509_EXPIRED && starts_later(d->peer_not_before, t->now)
                          ? FUTURE
                          : err;
    return err;
}
static const br_x509_pkey *peer_key(const br_x509_class * const *ctx, unsigned *usages)
{
    rtaa_tls *t = (rtaa_tls *)ctx;
    if (t->info.verify_flags)
        return NULL;
    if (!t->legacy_pin)
        return t->verifier.vtable->get_pkey(&t->verifier.vtable, usages);
    if (usages)
        *usages = BR_KEYTYPE_SIGN;
    return br_x509_decoder_get_pkey(&t->decoder);
}
static const br_x509_class verify = {
    sizeof(rtaa_tls), begin_chain, begin_cert, append_cert, end_cert, end_chain, peer_key
};

static const uint16_t suites[] = {
    BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
};
static void negotiated(rtaa_tls *t)
{
    static const char * const names[] = {
        "TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256",
        "TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256",
        "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256", "TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256",
        "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384", "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384"
    };
    br_ssl_session_parameters sp;
    br_ssl_engine_get_session_parameters(&t->client.eng, &sp);
    for (size_t i = 0; i < sizeof suites / sizeof *suites; i++)
        if (suites[i] == sp.cipher_suite)
            memcpy(t->info.cipher_suite, names[i], strlen(names[i]) + 1);
    rtaa_secure_clear(&sp, sizeof sp);
    memcpy(t->info.tls_version, "TLSv1.2", 8);
    t->ready = t->info.handshake_complete = true;
}

static bool setup(rtaa_tls *t)
{
    const rtaa_tls_config *c = &t->config;
    t->identity.data = t->cert;
    t->identity.data_len = decode(t->cert, c->certificate, c->certificate_size, false);
    size_t n = decode(t->leaf, c->private_key, c->private_key_size, true);
    if (!n || !t->identity.data_len)
        return false;
    br_skey_decoder_init(&t->key);
    br_skey_decoder_push(&t->key, t->leaf, n);
    rtaa_secure_clear(t->leaf, n);
    const br_rsa_private_key *sk = br_skey_decoder_get_rsa(&t->key);
    if (br_skey_decoder_last_error(&t->key) || !matches_identity(t, sk))
        return false;
    if (!t->legacy_pin && !load_anchor(t, c))
        return false;

    br_ssl_client_init_full(&t->client, &t->verifier, &t->anchor, t->legacy_pin ? 0 : 1);
    br_ssl_engine_context *eng = &t->client.eng;
    /* Match the Mbed TLS 4.1 certificate profile for RSA and SHA-2. */
    br_x509_minimal_set_minrsa(&t->verifier, 256);
    for (int id = br_md5_ID; id < br_sha256_ID; ++id)
    {
        br_x509_minimal_set_hash(&t->verifier, id, NULL);
        br_ssl_engine_set_hash(eng, id, NULL);
    }
    br_ssl_engine_set_versions(eng, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(eng, suites, sizeof suites / sizeof *suites);
    br_ssl_engine_add_flags(eng, BR_OPT_NO_RENEGOTIATION);
    br_ssl_engine_set_buffer(eng, t->io, sizeof t->io, 1);
    t->vtable = &verify;
    br_ssl_engine_set_x509(eng, &t->vtable);
    br_ssl_client_set_single_rsa(&t->client, &t->identity, 1, sk, br_rsa_pkcs1_sign_get_default());
    if (!t->legacy_pin)
    {
        time_t now = time(NULL);
        if (now <= 0 || (uint64_t)now > UINT32_MAX)
            return false;
        t->now = (uint32_t)now;
        br_x509_minimal_set_time(&t->verifier, 719528u + (uint32_t)now / 86400u, (uint32_t)now % 86400u);
    }
    uint8_t seed[32];
    int rc = c->random(c->random_ctx, seed, sizeof seed);
    if (!rc)
        br_ssl_engine_inject_entropy(eng, seed, sizeof seed);
    rtaa_secure_clear(seed, sizeof seed);
    const char *host = c->trust_policy == RTAA_TLS_CA_HOSTNAME ? c->hostname : NULL;
    return !rc && br_ssl_client_reset(&t->client, host, 0);
}

int rtaa_tls_create(const rtaa_tls_config *c, rtaa_tls **out)
{
    if (!out)
        return RTAA_EINVAL;
    *out = NULL;
    bool legacy;
    if (!valid_tls_config(c, &legacy) || !c->random)
        return RTAA_EINVAL;
    rtaa_tls *t = c->memory.allocate(c->memory.ctx, sizeof *t);
    if (!t)
        return RTAA_EBOUNDS;
    memset(t, 0, sizeof *t);
    t->legacy_pin = legacy;
    t->info.verify_flags = UINT32_MAX;
    t->config = *c;
    if (!setup(t))
    {
        rtaa_tls_destroy(t);
        return RTAA_ESECURITY;
    }
    t->config.ca = t->config.certificate = t->config.private_key = NULL;
    t->config.hostname = NULL;
    *out = t;
    return RTAA_OK;
}
void rtaa_tls_destroy(rtaa_tls *t)
{
    if (!t)
        return;
    rtaa_allocator mem = t->config.memory;
    rtaa_secure_clear(t, sizeof *t);
    mem.release(mem.ctx, t);
}
int rtaa_tls_ingest(rtaa_tls *t, const uint8_t *p, size_t size)
{
    if (!t || (!p && size))
        return RTAA_EINVAL;
    if (t->failed)
        return RTAA_ESTATE;
    if (size > sizeof(t->input) - t->input_size)
    {
        t->failed = true;
        return RTAA_EBOUNDS;
    }
    if (size)
        memcpy(t->input + t->input_size, p, size);
    t->input_size += size;
    return RTAA_OK;
}
int rtaa_tls_output(rtaa_tls *t, uint8_t *p, size_t capacity, size_t *size)
{
    if (!t || !p || !size)
        return RTAA_EINVAL;
    if (capacity < t->output_size)
        return RTAA_EBOUNDS;
    *size = t->output_size;
    memcpy(p, t->output, *size);
    t->output_size = 0;
    return RTAA_OK;
}

static int fail(rtaa_tls *t, int error)
{
    t->info.error_code = error;
    t->failed = true;
    return RTAA_ESECURITY;
}

/* Stop at the next application record. The receiver associates all input
 * still pending at that point with the same AAP fragment. */
static int pump(rtaa_tls *t)
{
    br_ssl_engine_context *eng = &t->client.eng;
    for (;;)
    {
        size_t n;
        unsigned state = br_ssl_engine_current_state(eng);
        if (t->failed || (state & BR_SSL_CLOSED))
            return fail(t, br_ssl_engine_last_error(eng));
        if (state & BR_SSL_SENDREC)
        {
            const unsigned char *p = br_ssl_engine_sendrec_buf(eng, &n);
            if (!n || n > sizeof t->output - t->output_size)
                return fail(t, BR_ERR_TOO_LARGE);
            memcpy(t->output + t->output_size, p, n);
            t->output_size += n;
            br_ssl_engine_sendrec_ack(eng, n);
        }
        else if (!t->ready && (state & BR_SSL_SENDAPP))
        {
            if (t->info.verify_flags)
                return fail(t, BR_ERR_X509_NOT_TRUSTED);
            negotiated(t);
            return RTAA_OK;
        }
        else if (state & BR_SSL_RECVAPP)
            return RTAA_OK;
        else if (t->input_size && (state & BR_SSL_RECVREC))
        {
            unsigned char *p = br_ssl_engine_recvrec_buf(eng, &n);
            if (!n)
                return fail(t, BR_ERR_BAD_STATE);
            if (n > t->input_size)
                n = t->input_size;
            memcpy(p, t->input, n);
            t->input_size -= n;
            memmove(t->input, t->input + n, t->input_size);
            br_ssl_engine_recvrec_ack(eng, n);
        }
        else
            return RTAA_AGAIN;
    }
}

int rtaa_tls_handshake(rtaa_tls *t)
{
    if (!t || t->failed)
        return RTAA_ESTATE;
    return t->ready ? RTAA_OK : pump(t);
}
bool rtaa_tls_ready(const rtaa_tls *t)
{
    return t && t->ready && !t->failed;
}
int rtaa_tls_encrypt(rtaa_tls *t, const uint8_t *p, size_t size)
{
    if (!t || !p || !size || size > RTAA_PLAIN_MAX)
        return RTAA_EINVAL;
    if (!rtaa_tls_ready(t))
        return RTAA_ESTATE;
    br_ssl_engine_context *eng = &t->client.eng;
    size_t capacity;
    uint8_t *dst = br_ssl_engine_sendapp_buf(eng, &capacity);
    if (!dst || size > capacity)
        return fail(t, BR_ERR_BAD_LENGTH);
    memcpy(dst, p, size);
    br_ssl_engine_sendapp_ack(eng, size);
    br_ssl_engine_flush(eng, 0);
    int rc = pump(t);
    return rc < 0 ? rc : RTAA_OK;
}
int rtaa_tls_decrypt(rtaa_tls *t, uint8_t *p, size_t capacity, size_t *size)
{
    if (!t || !p || !size || !capacity || capacity > INT_MAX)
        return RTAA_EINVAL;
    *size = 0;
    if (!rtaa_tls_ready(t))
        return RTAA_ESTATE;
    int rc = pump(t);
    if (rc)
        return rc;
    size_t n;
    const uint8_t *data = br_ssl_engine_recvapp_buf(&t->client.eng, &n);
    if (!data || !n)
        return fail(t, BR_ERR_BAD_STATE);
    if (n > capacity)
        n = capacity;
    memcpy(p, data, n);
    br_ssl_engine_recvapp_ack(&t->client.eng, n);
    *size = n;
    return RTAA_OK;
}
size_t rtaa_tls_pending(const rtaa_tls *t)
{
    if (!t)
        return 0;
    size_t n;
    return t->input_size + (br_ssl_engine_recvapp_buf(&t->client.eng, &n) ? n : 0);
}
int rtaa_tls_get_diagnostics(const rtaa_tls *t, rtaa_tls_diagnostics *info)
{
    if (!t || !info)
        return RTAA_EINVAL;
    *info = t->info;
    return RTAA_OK;
}
