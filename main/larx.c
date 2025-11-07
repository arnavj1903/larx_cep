#include "larx.h"
#include <string.h>
#include <stdio.h>
#include "mbedtls/chachapoly.h"
#include "mbedtls/md.h"      // for HKDF-SHA256

static void u64_to_be(uint64_t x, uint8_t out[8]) {
    for (int i=7;i>=0;--i) { out[i] = (uint8_t)(x & 0xFF); x >>= 8; }
}

static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return -1;
    // Extract
    uint8_t prk[32];
    if (mbedtls_md_hmac(md, salt, salt_len, ikm, ikm_len, prk) != 0) return -1;
    // Expand (single/multi blocks)
    uint8_t T[32]; size_t t_len = 0; size_t out_len = 0; uint8_t c = 1;
    while (out_len < okm_len) {
        mbedtls_md_context_t ctx; mbedtls_md_init(&ctx);
        mbedtls_md_setup(&ctx, md, 1);
        mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk));
        if (t_len) mbedtls_md_hmac_update(&ctx, T, t_len);
        if (info && info_len) mbedtls_md_hmac_update(&ctx, info, info_len);
        mbedtls_md_hmac_update(&ctx, &c, 1);
        mbedtls_md_hmac_finish(&ctx, T);
        mbedtls_md_free(&ctx);
        size_t copy = (okm_len - out_len > 32) ? 32 : (okm_len - out_len);
        memcpy(okm + out_len, T, copy); out_len += copy; t_len = 32; c++;
    }
    return 0;
}

int larx_handshake_psk(
    larx_ctx_t *ctx,
    const uint8_t *psk, size_t psk_len,
    const uint8_t nonce_c[16],
    const uint8_t nonce_s[16],
    uint32_t session_id,
    int is_client)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->session_id = session_id;

    // IKM = PSK || nonce_c || nonce_s
    uint8_t ikm[128]; size_t ikm_len = 0;
    memcpy(ikm + ikm_len, psk, psk_len); ikm_len += psk_len;
    memcpy(ikm + ikm_len, nonce_c, 16); ikm_len += 16;
    memcpy(ikm + ikm_len, nonce_s, 16); ikm_len += 16;

    uint8_t prk[32];
    // salt can be a fixed label for v1
    const uint8_t salt[] = "LARX-CEP-v1";
    if (hkdf_sha256(ikm, ikm_len, salt, sizeof(salt)-1, NULL, 0, prk, sizeof(prk)) != 0)
        return -1;

    // Derive keys and base nonce top (4 bytes)
    const uint8_t info_tx[] = "k_tx|client->server";
    const uint8_t info_rx[] = "k_rx|server->client";
    const uint8_t info_nt[] = "nonce_base32";

    uint8_t kt[32], kr[32], nb[32];
    if (hkdf_sha256(prk, sizeof(prk), NULL, 0, info_tx, sizeof(info_tx)-1, kt, 32) != 0) return -1;
    if (hkdf_sha256(prk, sizeof(prk), NULL, 0, info_rx, sizeof(info_rx)-1, kr, 32) != 0) return -1;
    if (hkdf_sha256(prk, sizeof(prk), NULL, 0, info_nt, sizeof(info_nt)-1, nb, 32) != 0) return -1;

    // Role-based assignment
    if (is_client) {
        memcpy(ctx->k_tx, kt, 32);
        memcpy(ctx->k_rx, kr, 32);
    } else {
        memcpy(ctx->k_tx, kr, 32); // reverse on server
        memcpy(ctx->k_rx, kt, 32);
    }
    memcpy(ctx->base_nonce, nb, 4); // use top 32 bits as base prefix
    ctx->ctr_tx = 0; ctx->rx_max = 0; ctx->rx_window = 0;
    return 0;
}

void larx_build_header(uint8_t hdr[LARX_HDR_LEN], uint8_t type, uint8_t flags,
                       uint32_t session_id, uint64_t ctr) {
    memset(hdr, 0, LARX_HDR_LEN);
    hdr[0] = LARX_VER;
    hdr[1] = type;
    hdr[2] = flags;
    // session_id: store 3 bytes big-endian in hdr[3..5]
    hdr[3] = (session_id >> 16) & 0xFF;
    hdr[4] = (session_id >> 8) & 0xFF;
    hdr[5] = (session_id) & 0xFF;
    uint8_t be[8]; u64_to_be(ctr, be);
    memcpy(hdr + 8, be, 8); // hdr[8..15] = counter
}

static void build_nonce(const larx_ctx_t *ctx, uint64_t ctr, uint8_t nonce[12]) {
    // nonce = base_nonce(4) || ctr64_be(8)
    memcpy(nonce, ctx->base_nonce, 4);
    u64_to_be(ctr, nonce+4);
}

int larx_seal(larx_ctx_t *ctx,
              uint8_t type, uint8_t flags,
              const uint8_t *pt, size_t pt_len,
              uint8_t *out_hdr, uint8_t *out_ct, uint8_t *out_tag) {
    uint64_t ctr = ctx->ctr_tx++;
    larx_build_header(out_hdr, type, flags, ctx->session_id, ctr);

    uint8_t nonce[12]; build_nonce(ctx, ctr, nonce);

    mbedtls_chachapoly_context cp; mbedtls_chachapoly_init(&cp);
    if (mbedtls_chachapoly_setkey(&cp, ctx->k_tx) != 0) return -1;
    if (mbedtls_chachapoly_encrypt_and_tag(&cp,
            pt_len, nonce, out_hdr, LARX_HDR_LEN,
            pt, out_ct, out_tag) != 0) { mbedtls_chachapoly_free(&cp); return -1; }
    mbedtls_chachapoly_free(&cp);
    return 0;
}

static int replay_ok(larx_ctx_t *ctx, uint64_t ctr) {
    if (ctr + 64 <= ctx->rx_max) return 0; // too old
    if (ctr > ctx->rx_max) return 1;       // ahead is ok
    // within window
    uint64_t offset = ctx->rx_max - ctr;
    return ((ctx->rx_window >> offset) & 1ULL) == 0ULL;
}

static void replay_commit(larx_ctx_t *ctx, uint64_t ctr) {
    if (ctr > ctx->rx_max) {
        uint64_t shift = (ctr - ctx->rx_max);
        if (shift >= 64) ctx->rx_window = 0ULL;
        else ctx->rx_window <<= shift;
        ctx->rx_window |= 1ULL;
        ctx->rx_max = ctr;
    } else {
        uint64_t offset = ctx->rx_max - ctr;
        ctx->rx_window |= (1ULL << offset);
    }
}

int larx_open(larx_ctx_t *ctx,
              const uint8_t *hdr,
              const uint8_t *ct, size_t ct_len,
              const uint8_t *tag,
              uint8_t *out_pt, size_t *out_pt_len) {
    if (hdr[0] != LARX_VER) return -1;
    // parse counter
    uint64_t ctr = 0; for (int i=8;i<16;i++){ ctr = (ctr<<8) | hdr[i]; }
    if (!replay_ok(ctx, ctr)) return -2; // replay

    uint8_t nonce[12]; build_nonce(ctx, ctr, nonce);

    mbedtls_chachapoly_context cp; mbedtls_chachapoly_init(&cp);
    if (mbedtls_chachapoly_setkey(&cp, ctx->k_rx) != 0) return -1;
    int rc = mbedtls_chachapoly_auth_decrypt(&cp,
            ct_len, nonce, hdr, LARX_HDR_LEN,
            ct, tag, out_pt);
    mbedtls_chachapoly_free(&cp);
    if (rc != 0) return -3; // auth fail

    *out_pt_len = ct_len;
    replay_commit(ctx, ctr);
    return 0;
}
