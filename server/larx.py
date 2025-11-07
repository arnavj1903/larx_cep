from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes, hmac

# HKDF-SHA256 (simple, local)
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    # Extract
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    prk = h.finalize()
    # Expand
    okm = b""; T = b""; c = 1
    while len(okm) < length:
        h = hmac.HMAC(prk, hashes.SHA256())
        h.update(T)
        h.update(info)
        h.update(bytes([c]))
        T = h.finalize()
        okm += T
        c += 1
    return okm[:length]

class Larx:
    HDR_LEN = 16
    TAG_LEN = 16

    def __init__(self, psk: bytes, is_server: bool):
        self.psk = psk
        self.is_server = is_server
        self.k_tx = None
        self.k_rx = None
        self.base_nonce = None  # 4 bytes
        self.session_id = None
        self.rx_max = 0
        self.rx_window = 0

    def handshake_psk(self, nonce_c: bytes, nonce_s: bytes, session_id: int):
        self.session_id = session_id
        ikm = self.psk + nonce_c + nonce_s
        prk = hkdf_sha256(ikm, b"LARX-CEP-v1", b"", 32)
        k_tx = hkdf_sha256(prk, b"", b"k_tx|client->server", 32)
        k_rx = hkdf_sha256(prk, b"", b"k_rx|server->client", 32)
        nb  = hkdf_sha256(prk, b"", b"nonce_base32", 32)
        if self.is_server:
            self.k_tx, self.k_rx = k_rx, k_tx
        else:
            self.k_tx, self.k_rx = k_tx, k_rx
        self.base_nonce = nb[:4]

    @staticmethod
    def parse_header(hdr: bytes):
        assert len(hdr) == 16
        ver = hdr[0]; typ = hdr[1]; flags = hdr[2]
        sid = (hdr[3]<<16) | (hdr[4]<<8) | hdr[5]
        ctr = int.from_bytes(hdr[8:16], 'big')
        return ver, typ, flags, sid, ctr

    def build_nonce(self, ctr: int) -> bytes:
        return self.base_nonce + ctr.to_bytes(8, 'big')

    def open(self, hdr: bytes, ct: bytes, tag: bytes) -> bytes:
        ver, typ, flags, sid, ctr = self.parse_header(hdr)
        if sid != (self.session_id & 0xFFFFFF):
            raise ValueError("bad session id")
        # replay check (64 window)
        if ctr + 64 <= self.rx_max:
            raise ValueError("replay-old")
        nonce = self.build_nonce(ctr)
        aead = ChaCha20Poly1305(self.k_rx)
        pt = aead.decrypt(nonce, ct + tag, hdr)
        # commit
        if ctr > self.rx_max:
            shift = ctr - self.rx_max
            if shift >= 64: self.rx_window = 0
            else: self.rx_window <<= shift
            self.rx_window |= 1
            self.rx_max = ctr
        else:
            off = self.rx_max - ctr
            self.rx_window |= (1<<off)
        return pt

    def seal(self, typ: int, flags: int, ctr_tx: int, pt: bytes):
        hdr = bytearray(16)
        hdr[0] = 1; hdr[1] = typ; hdr[2] = flags
        sid24 = self.session_id & 0xFFFFFF
        hdr[3] = (sid24>>16)&0xFF; hdr[4] = (sid24>>8)&0xFF; hdr[5] = sid24&0xFF
        hdr[8:16] = ctr_tx.to_bytes(8,'big')
        nonce = self.build_nonce(ctr_tx)
        aead = ChaCha20Poly1305(self.k_tx)
        ct_tag = aead.encrypt(nonce, pt, bytes(hdr))
        return bytes(hdr), ct_tag[:-16], ct_tag[-16:]
