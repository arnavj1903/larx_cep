from larx import Larx

# Same PSK used by ESP32 demo
PSK = bytes([
    0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,
    0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f
])

# Paste the three hex strings printed by ESP32 here:
HDR_HEX = "012000a1b2c300000000000000000000"  # e.g. "01020000a1b2c30000000000000000"
CT_HEX  = "1d63c2106984bf682716c53ce3753a17c0f27756e237b72e9cb1693d"  # ciphertext of the plaintext
TAG_HEX = "713baf326f1151d9135bd03109799677"  # 16-byte tag

# Also paste the two 16-byte nonces used during handshake (print these on ESP32 if needed)
NONCE_C_HEX = "3dc18f6603654873b0d573489fa3385b"  # replace with real
NONCE_S_HEX = "2e7209bd1f8033fd29006e26d1733b66"  # replace with real
SESSION_ID  = 0x00A1B2C3

larx = Larx(PSK, is_server=True)
larx.handshake_psk(bytes.fromhex(NONCE_C_HEX), bytes.fromhex(NONCE_S_HEX), SESSION_ID)

pt = larx.open(bytes.fromhex(HDR_HEX), bytes.fromhex(CT_HEX), bytes.fromhex(TAG_HEX))
print("Decrypted:", pt.decode())
