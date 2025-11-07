#include <stdio.h>
#include <string.h>
#include "larx.h"
#include "esp_system.h"
#include "esp_log.h"
#include "esp_random.h"

static const char *TAG = "LARX";

static void print_hex(const char *label, const uint8_t *buf, size_t len){
    printf("%s (%u): ", label, (unsigned)len);
    for(size_t i=0;i<len;i++) printf("%02x", buf[i]);
    printf("\n");
}

void app_main(void)
{
    // Demo PSK (32 bytes)
    const uint8_t PSK[32] = {
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,
        0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f
    };

    // Nonces for handshake (random in real life)
    uint8_t nonce_c[16] = {0};
    uint8_t nonce_s[16] = {0};
    esp_fill_random(nonce_c, 16);
    esp_fill_random(nonce_s, 16);

    // Print nonces for verification
    print_hex("NONCE_C", nonce_c, 16);
    print_hex("NONCE_S", nonce_s, 16);

    larx_ctx_t ctx;
    uint32_t session_id = 0x00A1B2C3; // example
    int rc = larx_handshake_psk(&ctx, PSK, sizeof(PSK), nonce_c, nonce_s, session_id, 1);
    if (rc != 0) { ESP_LOGE(TAG, "handshake failed"); return; }

    // Prepare a plaintext payload
    const char *msg = "temperature=27.3,humidity=61";
    uint8_t hdr[LARX_HDR_LEN];
    uint8_t ct[128];
    uint8_t tag[LARX_TAG_LEN];

    rc = larx_seal(&ctx, LARX_TYPE_DATA, 0x00,
                   (const uint8_t*)msg, strlen(msg),
                   hdr, ct, tag);
    if (rc != 0) { ESP_LOGE(TAG, "seal failed"); return; }

    print_hex("HDR", hdr, LARX_HDR_LEN);
    print_hex("CT", ct, strlen(msg));
    print_hex("TAG", tag, LARX_TAG_LEN);

    // In a real app, publish MQTT payload = HDR||CT||TAG (binary)
}
