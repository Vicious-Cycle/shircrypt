"""Fallback backends for shircrypt: cryptography (preferred) or pure-Python AES-256."""

from __future__ import annotations

import hashlib

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    _HAS_CRYPTOGRAPHY = True
except Exception:  # ImportError or broken _cffi_backend on Termux
    _HAS_CRYPTOGRAPHY = False

# --- Pure-Python AES-256 (used only when neither Rust nor cryptography is available) ---
_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _expand_key_256(key: bytes) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8 - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4 : (r + 1) * 4], []) for r in range(15)]


def _aes256_encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 14:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        k = rk[rnd]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _aes256_decrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ rk[14][i] for i in range(16)]
    for rnd in range(13, -1, -1):
        # InvShiftRows
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_INV_SBOX[b] for b in s]
        k = rk[rnd]
        s = [s[i] ^ k[i] for i in range(16)]
        if rnd > 0:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                s[c] = _mul(a0, 14) ^ _mul(a1, 11) ^ _mul(a2, 13) ^ _mul(a3, 9)
                s[c + 1] = _mul(a0, 9) ^ _mul(a1, 14) ^ _mul(a2, 11) ^ _mul(a3, 13)
                s[c + 2] = _mul(a0, 13) ^ _mul(a1, 9) ^ _mul(a2, 14) ^ _mul(a3, 11)
                s[c + 3] = _mul(a0, 11) ^ _mul(a1, 13) ^ _mul(a2, 9) ^ _mul(a3, 14)
    return bytes(s)


def _validate_key(key: bytes | bytearray | memoryview) -> bytes:
    k = bytes(key)
    if len(k) != 32:
        raise ValueError(f"AES-256 key must be 32 bytes, got {len(k)}")
    return k


def _xor16(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(16, "big")


def ige256_encrypt(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    iv: bytes | bytearray | memoryview,
) -> bytes:
    k = _validate_key(key)
    iv_b = bytes(iv)
    if len(iv_b) != 32:
        raise ValueError(f"AES-256-IGE IV must be 32 bytes, got {len(iv_b)}")
    buf = bytes(data)
    if len(buf) % 16 != 0:
        raise ValueError(f"AES-256-IGE data length must be a multiple of 16, got {len(buf)}")

    iv_c = iv_b[:16]
    iv_p = iv_b[16:]
    out = bytearray(len(buf))
    if _HAS_CRYPTOGRAPHY:
        encryptor = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        enc_block = encryptor.update
    else:
        rk = _expand_key_256(k)
        enc_block = lambda b: _aes256_encrypt_block(rk, b)

    for offset in range(0, len(buf), 16):
        plain_block = buf[offset : offset + 16]
        enc = enc_block(_xor16(plain_block, iv_c))
        cipher_block = _xor16(enc, iv_p)
        out[offset : offset + 16] = cipher_block
        iv_c = cipher_block
        iv_p = plain_block
    if _HAS_CRYPTOGRAPHY:
        encryptor.finalize()
    return bytes(out)


def ige256_decrypt(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    iv: bytes | bytearray | memoryview,
) -> bytes:
    k = _validate_key(key)
    iv_b = bytes(iv)
    if len(iv_b) != 32:
        raise ValueError(f"AES-256-IGE IV must be 32 bytes, got {len(iv_b)}")
    buf = bytes(data)
    if len(buf) % 16 != 0:
        raise ValueError(f"AES-256-IGE data length must be a multiple of 16, got {len(buf)}")

    iv_c = iv_b[:16]
    iv_p = iv_b[16:]
    out = bytearray(len(buf))
    if _HAS_CRYPTOGRAPHY:
        decryptor = Cipher(algorithms.AES(k), modes.ECB()).decryptor()
        dec_block = decryptor.update
    else:
        rk = _expand_key_256(k)
        dec_block = lambda b: _aes256_decrypt_block(rk, b)

    for offset in range(0, len(buf), 16):
        cipher_block = buf[offset : offset + 16]
        dec = dec_block(_xor16(cipher_block, iv_p))
        plain_block = _xor16(dec, iv_c)
        out[offset : offset + 16] = plain_block
        iv_c = cipher_block
        iv_p = plain_block
    if _HAS_CRYPTOGRAPHY:
        decryptor.finalize()
    return bytes(out)


def ctr256_crypt(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    iv: bytes | bytearray | memoryview,
    offset: int = 0,
) -> bytes:
    k = _validate_key(key)
    iv_b = bytes(iv)
    if len(iv_b) != 16:
        raise ValueError(f"AES-256-CTR IV must be 16 bytes, got {len(iv_b)}")
    if offset < 0:
        raise ValueError(f"offset must be non-negative, got {offset}")
    buf = bytes(data)
    if not buf:
        return b""

    block_index, byte_offset = divmod(offset, 16)
    counter_int = (int.from_bytes(iv_b, "big") + block_index) % (1 << 128)
    if _HAS_CRYPTOGRAPHY:
        adjusted_iv = counter_int.to_bytes(16, "big")
        encryptor = Cipher(algorithms.AES(k), modes.CTR(adjusted_iv)).encryptor()
        if byte_offset:
            encryptor.update(b"\x00" * byte_offset)
        return encryptor.update(buf) + encryptor.finalize()

    rk = _expand_key_256(k)
    out = bytearray(len(buf))
    pos = 0
    while pos < len(buf):
        ks = _aes256_encrypt_block(rk, counter_int.to_bytes(16, "big"))
        counter_int = (counter_int + 1) % (1 << 128)
        take = min(16 - byte_offset, len(buf) - pos)
        for i in range(take):
            out[pos + i] = buf[pos + i] ^ ks[byte_offset + i]
        pos += take
        byte_offset = 0
    return bytes(out)


def cbc256_encrypt(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    iv: bytes | bytearray | memoryview,
) -> bytes:
    k = _validate_key(key)
    iv_b = bytes(iv)
    if len(iv_b) != 16:
        raise ValueError(f"AES-256-CBC IV must be 16 bytes, got {len(iv_b)}")
    buf = bytes(data)
    if len(buf) % 16 != 0:
        raise ValueError(f"AES-256-CBC data length must be a multiple of 16, got {len(buf)}")
    if _HAS_CRYPTOGRAPHY:
        enc = Cipher(algorithms.AES(k), modes.CBC(iv_b)).encryptor()
        return enc.update(buf) + enc.finalize()

    rk = _expand_key_256(k)
    prev = iv_b
    out = bytearray(len(buf))
    for offset in range(0, len(buf), 16):
        c = _aes256_encrypt_block(rk, _xor16(buf[offset : offset + 16], prev))
        out[offset : offset + 16] = c
        prev = c
    return bytes(out)


def cbc256_decrypt(
    data: bytes | bytearray | memoryview,
    key: bytes | bytearray | memoryview,
    iv: bytes | bytearray | memoryview,
) -> bytes:
    k = _validate_key(key)
    iv_b = bytes(iv)
    if len(iv_b) != 16:
        raise ValueError(f"AES-256-CBC IV must be 16 bytes, got {len(iv_b)}")
    buf = bytes(data)
    if len(buf) % 16 != 0:
        raise ValueError(f"AES-256-CBC data length must be a multiple of 16, got {len(buf)}")
    if _HAS_CRYPTOGRAPHY:
        dec = Cipher(algorithms.AES(k), modes.CBC(iv_b)).decryptor()
        return dec.update(buf) + dec.finalize()

    rk = _expand_key_256(k)
    prev = iv_b
    out = bytearray(len(buf))
    for offset in range(0, len(buf), 16):
        blk = buf[offset : offset + 16]
        out[offset : offset + 16] = _xor16(_aes256_decrypt_block(rk, blk), prev)
        prev = blk
    return bytes(out)


def compute_msg_key(
    auth_key: bytes | bytearray | memoryview,
    padded_plaintext: bytes | bytearray | memoryview,
    from_client: bool = True,
) -> bytes:
    ak = bytes(auth_key)
    if len(ak) != 256:
        raise ValueError(f"auth_key must be 256 bytes, got {len(ak)}")
    x = 0 if from_client else 8
    digest = hashlib.sha256(ak[88 + x : 88 + x + 32] + bytes(padded_plaintext)).digest()
    return digest[8:24]


def mtproto2_kdf(
    auth_key: bytes | bytearray | memoryview,
    msg_key: bytes | bytearray | memoryview,
    from_client: bool = True,
) -> tuple[bytes, bytes]:
    ak = bytes(auth_key)
    mk = bytes(msg_key)
    if len(ak) != 256:
        raise ValueError(f"auth_key must be 256 bytes, got {len(ak)}")
    if len(mk) != 16:
        raise ValueError(f"msg_key must be 16 bytes, got {len(mk)}")
    x = 0 if from_client else 8
    sha_a = hashlib.sha256(mk + ak[x : x + 36]).digest()
    sha_b = hashlib.sha256(ak[40 + x : 40 + x + 36] + mk).digest()
    aes_key = sha_a[0:8] + sha_b[8:24] + sha_a[24:32]
    aes_iv = sha_b[0:8] + sha_a[8:24] + sha_b[24:32]
    return aes_key, aes_iv
import hmac as _hmac


def mtproto2_encrypt_packet(
    auth_key: bytes | bytearray | memoryview,
    padded_plaintext: bytes | bytearray | memoryview,
    from_client: bool = True,
) -> tuple[bytes, bytes]:
    mk = compute_msg_key(auth_key, padded_plaintext, from_client=from_client)
    aes_key, aes_iv = mtproto2_kdf(auth_key, mk, from_client=from_client)
    return mk, ige256_encrypt(padded_plaintext, aes_key, aes_iv)


def mtproto2_decrypt_packet(
    auth_key: bytes | bytearray | memoryview,
    msg_key: bytes | bytearray | memoryview,
    ciphertext: bytes | bytearray | memoryview,
    from_client: bool = False,
) -> bytes:
    aes_key, aes_iv = mtproto2_kdf(auth_key, msg_key, from_client=from_client)
    plaintext = ige256_decrypt(ciphertext, aes_key, aes_iv)
    expected = compute_msg_key(auth_key, plaintext, from_client=from_client)
    if not _hmac.compare_digest(expected, bytes(msg_key)):
        raise ValueError("MTProto 2.0 msg_key verification failed")
    return plaintext

import math as _math
import os as _os
import random as _random
import struct as _struct


def _is_prime_u64(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def factorize_pq(pq: int) -> tuple[int, int]:
    if pq <= 1 or pq >= (1 << 64):
        raise ValueError(f"Invalid pq: {pq}")
    if pq % 2 == 0:
        other = pq // 2
        return (2, other) if 2 <= other else (other, 2)
    if _is_prime_u64(pq):
        raise ValueError(f"Invalid pq (prime, not composite): {pq}")

    rng = _random.Random(0x5348495244414C)
    while True:
        y = rng.randrange(1, pq)
        c = rng.randrange(1, pq)
        m = 128
        g = 1
        r = 1
        q = 1
        x = y
        ys = y
        while g == 1:
            x = y
            for _ in range(r):
                y = (pow(y, 2, pq) + c) % pq
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(m, r - k)):
                    y = (pow(y, 2, pq) + c) % pq
                    q = (q * abs(x - y)) % pq
                g = _math.gcd(q, pq)
                k += m
            r <<= 1
        if g == pq:
            while True:
                ys = (pow(ys, 2, pq) + c) % pq
                g = _math.gcd(abs(x - ys), pq)
                if g > 1:
                    break
        if g != pq:
            p = g
            other = pq // p
            return (p, other) if p <= other else (other, p)


class NativeAuthKey:
    __slots__ = ("_key", "_key_id_bytes", "_aux_hash", "_key_id")

    def __init__(self, key: bytes | bytearray | memoryview) -> None:
        raw = bytes(key)
        if len(raw) != 256:
            raise ValueError(f"auth_key must be 256 bytes, got {len(raw)}")
        self._key = raw
        sha1 = hashlib.sha1(raw).digest()
        self._aux_hash = sha1[:8]
        self._key_id_bytes = sha1[12:20]
        self._key_id = _struct.unpack("<Q", self._key_id_bytes)[0]

    @property
    def key(self) -> bytes:
        return self._key

    @property
    def key_id_bytes(self) -> bytes:
        return self._key_id_bytes

    @property
    def aux_hash(self) -> bytes:
        return self._aux_hash

    @property
    def key_id(self) -> int:
        return self._key_id

    def seal_packet(
        self,
        inner_payload: bytes | bytearray | memoryview,
        from_client: bool = True,
    ) -> bytes:
        inner = bytes(inner_payload)
        pad_len = (16 - ((len(inner) + 12) % 16)) % 16 + 12
        padded = inner + _os.urandom(pad_len)
        mk, ct = mtproto2_encrypt_packet(self._key, padded, from_client=from_client)
        return self._key_id_bytes + mk + ct

    def open_packet(
        self,
        packet: bytes | bytearray | memoryview,
        from_client: bool = False,
    ) -> bytes:
        pkt = bytes(packet)
        if len(pkt) < 40:
            raise ValueError("MTProto packet too short")
        if not _hmac.compare_digest(pkt[:8], self._key_id_bytes):
            raise ValueError("auth_key_id mismatch")
        msg_key = pkt[8:24]
        ciphertext = pkt[24:]
        if len(ciphertext) % 16 != 0:
            raise ValueError("Ciphertext length is not a multiple of 16")
        return mtproto2_decrypt_packet(self._key, msg_key, ciphertext, from_client=from_client)

    def seal_wire_message(
        self,
        salt: int,
        session_id: int,
        msg_id: int,
        seq_no: int,
        body: bytes | bytearray | memoryview,
        from_client: bool = True,
    ) -> bytes:
        b = bytes(body)
        inner = _struct.pack("<qQqII", int(salt), int(session_id), int(msg_id), int(seq_no), len(b)) + b
        return self.seal_packet(inner, from_client=from_client)

    def open_wire_message(
        self,
        packet: bytes | bytearray | memoryview,
        from_client: bool = False,
    ) -> tuple[int, int, int, int, bytes]:
        plain = self.open_packet(packet, from_client=from_client)
        if len(plain) < 32:
            raise ValueError("Decrypted MTProto wire payload too short")
        salt, session_id, msg_id, seq_no, msg_len = _struct.unpack_from("<qQqII", plain, 0)
        if 32 + msg_len > len(plain):
            raise ValueError("Invalid inner msg_len in MTProto packet")
        return salt, session_id, msg_id, seq_no, plain[32 : 32 + msg_len]


class Ctr256Stream:
    """Stateful AES-256-CTR stream cipher."""

    def __init__(self, key: bytes | bytearray | memoryview, iv: bytes | bytearray | memoryview) -> None:
        k = _validate_key(key)
        v = bytes(iv)
        if len(v) != 16:
            raise ValueError(f"AES-256-CTR IV must be 16 bytes, got {len(v)}")
        if _HAS_CRYPTOGRAPHY:
            self._enc = Cipher(algorithms.AES(k), modes.CTR(v)).encryptor()
            self._key = b""
            self._iv = b""
            self._offset = 0
        else:
            self._enc = None
            self._key = k
            self._iv = v
            self._offset = 0

    def update(self, data: bytes | bytearray | memoryview) -> bytes:
        buf = bytes(data)
        if not buf:
            return b""
        if self._enc is not None:
            return self._enc.update(buf)
        out = ctr256_crypt(buf, self._key, self._iv, offset=self._offset)
        self._offset += len(buf)
        return out


class TLBinaryWriter:
    """Binary writer for MTProto Type Language (TL)."""

    def __init__(self, capacity: int = 256) -> None:
        self._buf = bytearray()

    def write_int(self, val: int) -> None:
        self._buf.extend(_struct.pack("<i", val))

    def write_uint(self, val: int) -> None:
        self._buf.extend(_struct.pack("<I", val))

    def write_long(self, val: int) -> None:
        self._buf.extend(_struct.pack("<q", val))

    def write_double(self, val: float) -> None:
        self._buf.extend(_struct.pack("<d", val))

    def write_bool(self, val: bool) -> None:
        self._buf.extend(_struct.pack("<I", 0x997275B5 if val else 0xBC799737))

    def write_raw(self, data: bytes | bytearray | memoryview) -> None:
        self._buf.extend(data)

    def write_bytes(self, data: bytes | bytearray | memoryview) -> None:
        b = bytes(data)
        n = len(b)
        if n < 254:
            self._buf.append(n)
            hdr = 1
        elif n < (1 << 24):
            self._buf.append(254)
            self._buf.extend(n.to_bytes(3, "little"))
            hdr = 4
        else:
            raise ValueError(f"TL bytes length {n} exceeds 24-bit maximum (16777215)")
        self._buf.extend(b)
        pad = (4 - ((hdr + n) % 4)) % 4
        if pad:
            self._buf.extend(b"\x00" * pad)

    def write_string(self, text: str) -> None:
        self.write_bytes(text.encode("utf-8"))

    def to_bytes(self) -> bytes:
        return bytes(self._buf)


class TLBinaryReader:
    """Binary reader for MTProto Type Language (TL)."""

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._data = bytes(data)
        self._pos = 0

    @property
    def remaining(self) -> int:
        return max(0, len(self._data) - self._pos)

    def read_raw(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError("Unexpected EOF in TLBinaryReader")
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def read_int(self) -> int:
        val = _struct.unpack_from("<i", self._data, self._pos)[0]
        self._pos += 4
        return int(val)

    def read_uint(self) -> int:
        val = _struct.unpack_from("<I", self._data, self._pos)[0]
        self._pos += 4
        return int(val)

    def read_long(self) -> int:
        val = _struct.unpack_from("<q", self._data, self._pos)[0]
        self._pos += 8
        return int(val)

    def read_double(self) -> float:
        val = _struct.unpack_from("<d", self._data, self._pos)[0]
        self._pos += 8
        return float(val)

    def read_bool(self) -> bool:
        cid = self.read_uint()
        if cid == 0x997275B5:
            return True
        if cid == 0xBC799737:
            return False
        raise ValueError(f"Invalid TL Bool constructor: 0x{cid:08x}")

    def read_bytes(self) -> bytes:
        if self._pos >= len(self._data):
            raise ValueError("Unexpected EOF reading TL bytes length")
        first = self._data[self._pos]
        if first < 254:
            self._pos += 1
            n, hdr = first, 1
        else:
            if self._pos + 4 > len(self._data):
                raise ValueError("Unexpected EOF reading extended TL bytes length")
            n = int.from_bytes(self._data[self._pos + 1 : self._pos + 4], "little")
            self._pos += 4
            hdr = 4
        if self._pos + n > len(self._data):
            raise ValueError("Unexpected EOF reading TL bytes payload")
        out = self._data[self._pos : self._pos + n]
        pad = (4 - ((hdr + n) % 4)) % 4
        if self._pos + n + pad > len(self._data):
            raise ValueError("Unexpected EOF reading TL bytes padding")
        self._pos += n + pad
        return out

    def read_string(self) -> str:
        return self.read_bytes().decode("utf-8")
