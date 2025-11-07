#pragma once
#include <stdint.h>
#include <stddef.h>

#define LARX_VER      0x01
#define LARX_TYPE_DATA  0x20
#define LARX_TYPE_REKEY 0x30
#define LARX_HDR_LEN    16
#define LARX_TAG_LEN    16

// Context per direction/session
typedef struct {
    uint8_t k_tx[32];       // transmit key
    uint8_t k_rx[32];       // receive key
    uint8_t base_nonce[4];  // top 32 bits of nonce base
    uint32_t session_id;    // 24 bits used in header (we store 32)
    uint64_t ctr_tx;        // transmit counter
    uint64_t rx_max;        // highest seen counter (for replay)
    uint64_t rx_window;     // 64-bit sliding window bitmap
} larx_ctx_t;

// Minimal handshake (PSK + two nonces) → derive k_tx/k_rx/base_nonce
int larx_handshake_psk(
    larx_ctx_t *ctx,
    const uint8_t *psk, size_t psk_len,
    const uint8_t nonce_c[16],
    const uint8_t nonce_s[16],
    uint32_t session_id,
    int is_client // 1=client (tx: client->server), 0=server
);

// Build 16-byte header; increments ctr_tx internally on seal.
void larx_build_header(uint8_t hdr[LARX_HDR_LEN], uint8_t type, uint8_t flags,
                       uint32_t session_id, uint64_t ctr);

// AEAD seal/open using ChaCha20-Poly1305 (IETF 96-bit nonce)
int larx_seal(larx_ctx_t *ctx,
              uint8_t type, uint8_t flags,
              const uint8_t *pt, size_t pt_len,
              uint8_t *out_hdr, uint8_t *out_ct, uint8_t *out_tag);

int larx_open(larx_ctx_t *ctx,
              const uint8_t *hdr,
              const uint8_t *ct, size_t ct_len,
              const uint8_t *tag,
              uint8_t *out_pt, size_t *out_pt_len);
