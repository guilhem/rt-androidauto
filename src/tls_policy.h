/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RTAA_TLS_POLICY_H
#define RTAA_TLS_POLICY_H
#include "rtaa/tls.h"

static const uint8_t gal_root_sha256[32] = {
    0x49, 0xe5, 0x2e, 0xfc, 0x13, 0xad, 0x2e, 0xd0, 0x9f, 0x20, 0x4c, 0x3b, 0x10, 0x69, 0x8b, 0xd8,
    0x4b, 0xb7, 0x10, 0x5f, 0x51, 0x05, 0x58, 0xaa, 0x14, 0xb8, 0x11, 0x9a, 0x5c, 0x4a, 0xd1, 0x7f
};

static bool valid_tls_config(const rtaa_tls_config *c, bool *legacy_pin)
{
    if (!c || !c->memory.allocate || !c->memory.release || !c->random || !c->certificate ||
        !c->certificate_size || !c->private_key || !c->private_key_size)
        return false;
    *legacy_pin = c->trust_policy == RTAA_TLS_CA_HOSTNAME && c->peer_fingerprint && !c->ca &&
                  !c->ca_size && !c->hostname;
    if (c->trust_policy < RTAA_TLS_CA_HOSTNAME || c->trust_policy > RTAA_TLS_CERT_PINNING ||
        (!*legacy_pin && (!c->ca || !c->ca_size)) ||
        (c->trust_policy == RTAA_TLS_CA_HOSTNAME && !*legacy_pin &&
         (!c->hostname || !*c->hostname || c->peer_fingerprint)) ||
        (c->trust_policy == RTAA_TLS_ANDROID_AUTO_CA && c->peer_fingerprint) ||
        (c->trust_policy == RTAA_TLS_CERT_PINNING && !c->peer_fingerprint))
        return false;
    return true;
}
#endif
