use aes::cipher::{
    generic_array::GenericArray, BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut,
    KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek,
};
use aes::Aes256;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::ops::Deref;
use zeroize::Zeroize;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

const GIL_RELEASE_THRESHOLD: usize = 4096;

#[inline]
fn xor16_into(dst: &mut [u8; 16], a: &[u8], b: &[u8]) {
    for i in 0..16 {
        dst[i] = a[i] ^ b[i];
    }
}

#[inline]
fn ct_eq_8(a: &[u8; 8], b: &[u8]) -> bool {
    if b.len() != 8 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn validate_key(key: &[u8]) -> PyResult<()> {
    if key.len() != 32 {
        return Err(PyValueError::new_err(format!(
            "AES-256 key must be 32 bytes, got {}",
            key.len()
        )));
    }
    Ok(())
}

fn validate_auth_key(auth_key: &[u8]) -> PyResult<()> {
    if auth_key.len() != 256 {
        return Err(PyValueError::new_err(format!(
            "auth_key must be 256 bytes, got {}",
            auth_key.len()
        )));
    }
    Ok(())
}

fn validate_ige_args(data: &[u8], key: &[u8], iv: &[u8]) -> PyResult<()> {
    validate_key(key)?;
    if iv.len() != 32 {
        return Err(PyValueError::new_err(format!(
            "AES-256-IGE IV must be 32 bytes, got {}",
            iv.len()
        )));
    }
    if data.len() % 16 != 0 {
        return Err(PyValueError::new_err(format!(
            "AES-256-IGE data length must be a multiple of 16, got {}",
            data.len()
        )));
    }
    Ok(())
}

fn validate_cbc_args(data: &[u8], key: &[u8], iv: &[u8]) -> PyResult<()> {
    validate_key(key)?;
    if iv.len() != 16 {
        return Err(PyValueError::new_err(format!(
            "AES-256-CBC IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    if data.len() % 16 != 0 {
        return Err(PyValueError::new_err(format!(
            "AES-256-CBC data length must be a multiple of 16, got {}",
            data.len()
        )));
    }
    Ok(())
}

fn ige256_encrypt_core(data: &[u8], key: &[u8], iv: &[u8], out: &mut [u8]) {
    let mut key_arr = *GenericArray::from_slice(key);
    let cipher = Aes256::new(&key_arr);
    key_arr.zeroize();

    let mut iv_c = [0u8; 16];
    let mut iv_p = [0u8; 16];
    iv_c.copy_from_slice(&iv[..16]);
    iv_p.copy_from_slice(&iv[16..32]);

    let mut block = [0u8; 16];
    for (plain_chunk, out_chunk) in data.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        xor16_into(&mut block, plain_chunk, &iv_c);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        for i in 0..16 {
            let c = block[i] ^ iv_p[i];
            out_chunk[i] = c;
            iv_c[i] = c;
            iv_p[i] = plain_chunk[i];
        }
    }
    iv_c.zeroize();
    iv_p.zeroize();
    block.zeroize();
}

fn ige256_encrypt_in_place(buf: &mut [u8], key: &[u8], iv: &[u8]) {
    let mut key_arr = *GenericArray::from_slice(key);
    let cipher = Aes256::new(&key_arr);
    key_arr.zeroize();

    let mut iv_c = [0u8; 16];
    let mut iv_p = [0u8; 16];
    iv_c.copy_from_slice(&iv[..16]);
    iv_p.copy_from_slice(&iv[16..32]);

    let mut block = [0u8; 16];
    let mut plain_copy = [0u8; 16];
    for chunk in buf.chunks_exact_mut(16) {
        plain_copy.copy_from_slice(chunk);
        xor16_into(&mut block, &plain_copy, &iv_c);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        for i in 0..16 {
            let c = block[i] ^ iv_p[i];
            chunk[i] = c;
            iv_c[i] = c;
            iv_p[i] = plain_copy[i];
        }
    }
    iv_c.zeroize();
    iv_p.zeroize();
    block.zeroize();
    plain_copy.zeroize();
}

fn ige256_decrypt_core(data: &[u8], key: &[u8], iv: &[u8], out: &mut [u8]) {
    let mut key_arr = *GenericArray::from_slice(key);
    let cipher = Aes256::new(&key_arr);
    key_arr.zeroize();

    let mut iv_c = [0u8; 16];
    let mut iv_p = [0u8; 16];
    iv_c.copy_from_slice(&iv[..16]);
    iv_p.copy_from_slice(&iv[16..32]);

    let mut block = [0u8; 16];
    for (cipher_chunk, out_chunk) in data.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        xor16_into(&mut block, cipher_chunk, &iv_p);
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
        for i in 0..16 {
            let p = block[i] ^ iv_c[i];
            out_chunk[i] = p;
            iv_c[i] = cipher_chunk[i];
            iv_p[i] = p;
        }
    }
    iv_c.zeroize();
    iv_p.zeroize();
    block.zeroize();
}

fn ctr256_crypt_core(data: &[u8], key: &[u8], iv: &[u8], offset: u64, out: &mut [u8]) {
    out.copy_from_slice(data);
    let mut cipher = Aes256Ctr::new_from_slices(key, iv).expect("validated key and iv");
    if offset > 0 {
        cipher.seek(offset);
    }
    cipher.apply_keystream(out);
}

fn cbc256_encrypt_core(data: &[u8], key: &[u8], iv: &[u8], out: &mut [u8]) {
    out.copy_from_slice(data);
    let mut enc = Aes256CbcEnc::new_from_slices(key, iv).expect("validated key and iv");
    for chunk in out.chunks_exact_mut(16) {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
    }
}

fn cbc256_decrypt_core(data: &[u8], key: &[u8], iv: &[u8], out: &mut [u8]) {
    out.copy_from_slice(data);
    let mut dec = Aes256CbcDec::new_from_slices(key, iv).expect("validated key and iv");
    let mut blocks = [GenericArray::default(); 8];
    let mut chunks = out.chunks_exact_mut(128);
    for chunk in &mut chunks {
        for (b, c) in blocks.iter_mut().zip(chunk.chunks_exact(16)) {
            b.copy_from_slice(c);
        }
        dec.decrypt_blocks_mut(&mut blocks);
        for (b, c) in blocks.iter().zip(chunk.chunks_exact_mut(16)) {
            c.copy_from_slice(b);
        }
    }
    for rem in chunks.into_remainder().chunks_exact_mut(16) {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(rem));
    }
}

fn compute_msg_key_core(auth_key: &[u8], padded_plaintext: &[u8], from_client: bool) -> [u8; 16] {
    let x = if from_client { 0 } else { 8 };
    let mut hasher = Sha256::new();
    hasher.update(&auth_key[88 + x..88 + x + 32]);
    hasher.update(padded_plaintext);
    let digest = hasher.finalize();
    let mut msg_key = [0u8; 16];
    msg_key.copy_from_slice(&digest[8..24]);
    msg_key
}

fn mtproto2_kdf_core(auth_key: &[u8], msg_key: &[u8], from_client: bool) -> ([u8; 32], [u8; 32]) {
    let x = if from_client { 0 } else { 8 };

    let mut ha = Sha256::new();
    ha.update(msg_key);
    ha.update(&auth_key[x..x + 36]);
    let mut sha_a = ha.finalize();

    let mut hb = Sha256::new();
    hb.update(&auth_key[40 + x..40 + x + 36]);
    hb.update(msg_key);
    let mut sha_b = hb.finalize();

    let mut aes_key = [0u8; 32];
    aes_key[0..8].copy_from_slice(&sha_a[0..8]);
    aes_key[8..24].copy_from_slice(&sha_b[8..24]);
    aes_key[24..32].copy_from_slice(&sha_a[24..32]);

    let mut aes_iv = [0u8; 32];
    aes_iv[0..8].copy_from_slice(&sha_b[0..8]);
    aes_iv[8..24].copy_from_slice(&sha_a[8..24]);
    aes_iv[24..32].copy_from_slice(&sha_b[24..32]);

    sha_a.zeroize();
    sha_b.zeroize();
    (aes_key, aes_iv)
}

#[inline]
fn mul_mod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

#[inline]
fn step_poly(y: u64, c: u64, m: u64) -> u64 {
    let sq = (y as u128 * y as u128) % m as u128;
    ((sq + c as u128) % m as u128) as u64
}

#[inline]
fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn mod_pow_u64(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut res: u64 = 1;
    base %= m;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod(res, base, m);
        }
        base = mul_mod(base, base, m);
        exp >>= 1;
    }
    res
}

fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    let mut d = n - 1;
    let mut s = 0u32;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    for a in [2u64, 325, 9375, 28178, 450775, 9780504, 1795265022] {
        if a % n == 0 {
            continue;
        }
        let mut x = mod_pow_u64(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 0..(s - 1) {
            x = mul_mod(x, x, n);
            if x == n - 1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn factorize_pq_core(pq: u64) -> Result<(u64, u64), &'static str> {
    if pq <= 1 {
        return Err("Invalid pq: must be > 1");
    }
    if pq % 2 == 0 {
        let other = pq / 2;
        return Ok(if 2 <= other { (2, other) } else { (other, 2) });
    }
    if is_prime_u64(pq) {
        return Err("Invalid pq: must be composite");
    }

    let mut rng_state: u64 = 0x5348_4952_4441_4C;
    let mut next_rand = || -> u64 {
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng_state >> 1
    };

    loop {
        let mut y = (next_rand() % (pq - 1)) + 1;
        let c = (next_rand() % (pq - 1)) + 1;
        let m: u64 = 128;
        let mut g: u64 = 1;
        let mut r: u64 = 1;
        let mut q: u64 = 1;
        let mut x = y;
        let mut ys = y;

        while g == 1 {
            x = y;
            for _ in 0..r {
                y = step_poly(y, c, pq);
            }
            let mut k: u64 = 0;
            while k < r && g == 1 {
                ys = y;
                let limit = m.min(r - k);
                for _ in 0..limit {
                    y = step_poly(y, c, pq);
                    q = mul_mod(q, x.abs_diff(y), pq);
                }
                g = gcd_u64(q, pq);
                k += m;
            }
            r <<= 1;
        }
        if g == pq {
            loop {
                ys = step_poly(ys, c, pq);
                g = gcd_u64(x.abs_diff(ys), pq);
                if g > 1 {
                    break;
                }
            }
        }
        if g != pq {
            let p = g;
            let other = pq / p;
            return Ok(if p <= other { (p, other) } else { (other, p) });
        }
    }
}

/// Input buffer accepting `bytes`, `bytearray`, `memoryview` and any other
/// C-contiguous byte buffer. `bytes` is borrowed zero-copy; other buffer
/// types are copied once (and wiped on drop, since they may hold key material).
enum Buf<'py> {
    Bytes(Bound<'py, PyBytes>),
    Owned(Vec<u8>),
}

impl<'py> FromPyObject<'py> for Buf<'py> {
    fn extract_bound(ob: &Bound<'py, PyAny>) -> PyResult<Self> {
        if let Ok(b) = ob.downcast::<PyBytes>() {
            return Ok(Buf::Bytes(b.clone()));
        }
        let buf: PyBuffer<u8> = PyBuffer::get_bound(ob)?;
        if !buf.is_c_contiguous() {
            return Err(PyValueError::new_err("buffer must be C-contiguous"));
        }
        Ok(Buf::Owned(buf.to_vec(ob.py())?))
    }
}

impl Deref for Buf<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Buf::Bytes(b) => b.as_bytes(),
            Buf::Owned(v) => v.as_slice(),
        }
    }
}

impl Drop for Buf<'_> {
    fn drop(&mut self) {
        if let Buf::Owned(v) = self {
            v.zeroize();
        }
    }
}

/// Persistent 2048-bit MTProto 2.0 AuthKey held in Rust memory.
/// Provides single-allocation `seal_packet` and zero-slice `open_packet`.
#[pyclass(frozen)]
struct NativeAuthKey {
    key: [u8; 256],
    key_id_bytes: [u8; 8],
    aux_hash: [u8; 8],
    key_id: u64,
}

impl Drop for NativeAuthKey {
    fn drop(&mut self) {
        self.key.zeroize();
        self.key_id_bytes.zeroize();
        self.aux_hash.zeroize();
    }
}

#[pymethods]
impl NativeAuthKey {
    #[new]
    fn new(key: Buf<'_>) -> PyResult<Self> {
        let key_slice: &[u8] = &key;
        validate_auth_key(key_slice)?;
        let mut key_arr = [0u8; 256];
        key_arr.copy_from_slice(key_slice);

        let sha1 = Sha1::digest(&key_arr);
        let mut aux_hash = [0u8; 8];
        aux_hash.copy_from_slice(&sha1[..8]);
        let mut key_id_bytes = [0u8; 8];
        key_id_bytes.copy_from_slice(&sha1[12..20]);
        let key_id = u64::from_le_bytes(key_id_bytes);

        Ok(Self {
            key: key_arr,
            key_id_bytes,
            aux_hash,
            key_id,
        })
    }

    #[getter]
    fn key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.key)
    }

    #[getter]
    fn key_id_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.key_id_bytes)
    }

    #[getter]
    fn aux_hash<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.aux_hash)
    }

    #[getter]
    fn key_id(&self) -> u64 {
        self.key_id
    }

    /// Seal `inner_payload` into `[8B key_id][16B msg_key][ciphertext]` in a single allocation.
    #[pyo3(signature = (inner_payload, from_client = true))]
    fn seal_packet<'py>(
        &self,
        py: Python<'py>,
        inner_payload: Buf<'py>,
        from_client: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let inner: &[u8] = &inner_payload;
        let inner_len = inner.len();
        let pad_len = (16 - ((inner_len + 12) % 16)) % 16 + 12;
        let padded_len = inner_len + pad_len;

        PyBytes::new_bound_with(py, 24 + padded_len, |out| {
            let (header, ct_out) = out.split_at_mut(24);
            header[..8].copy_from_slice(&self.key_id_bytes);
            ct_out[..inner_len].copy_from_slice(inner);
            getrandom::getrandom(&mut ct_out[inner_len..])
                .map_err(|e| PyValueError::new_err(format!("RNG error: {e}")))?;

            let mut run = || {
                let msg_key = compute_msg_key_core(&self.key, ct_out, from_client);
                header[8..24].copy_from_slice(&msg_key);
                let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(&self.key, &msg_key, from_client);
                ige256_encrypt_in_place(ct_out, &aes_key, &aes_iv);
                aes_key.zeroize();
                aes_iv.zeroize();
            };
            if padded_len >= GIL_RELEASE_THRESHOLD {
                py.allow_threads(run);
            } else {
                run();
            }
            Ok(())
        })
    }

    /// Open and authenticate `[8B key_id][16B msg_key][ciphertext]` without Python slicing.
    #[pyo3(signature = (packet, from_client = false))]
    fn open_packet<'py>(
        &self,
        py: Python<'py>,
        packet: Buf<'py>,
        from_client: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pkt: &[u8] = &packet;
        if pkt.len() < 24 + 16 {
            return Err(PyValueError::new_err("MTProto packet too short"));
        }
        if !ct_eq_8(&self.key_id_bytes, &pkt[..8]) {
            return Err(PyValueError::new_err("auth_key_id mismatch"));
        }
        let msg_key = &pkt[8..24];
        let ciphertext = &pkt[24..];
        if ciphertext.len() % 16 != 0 {
            return Err(PyValueError::new_err(
                "Ciphertext length is not a multiple of 16",
            ));
        }

        PyBytes::new_bound_with(py, ciphertext.len(), |out| {
            let mut valid = false;
            let mut run = || {
                let (mut aes_key, mut aes_iv) =
                    mtproto2_kdf_core(&self.key, msg_key, from_client);
                ige256_decrypt_core(ciphertext, &aes_key, &aes_iv, out);
                aes_key.zeroize();
                aes_iv.zeroize();
                let expected = compute_msg_key_core(&self.key, out, from_client);
                valid = ct_eq_16(&expected, msg_key);
            };
            if ciphertext.len() >= GIL_RELEASE_THRESHOLD {
                py.allow_threads(run);
            } else {
                run();
            }
            if !valid {
                out.zeroize();
                return Err(PyValueError::new_err(
                    "MTProto 2.0 msg_key verification failed",
                ));
            }
            Ok(())
        })
    }

    /// Fused MTProto 2.0 wire framing + padding + KDF + AES-256-IGE in one allocation.
    #[pyo3(signature = (salt, session_id, msg_id, seq_no, body, from_client = true))]
    fn seal_wire_message<'py>(
        &self,
        py: Python<'py>,
        salt: i64,
        session_id: u64,
        msg_id: i64,
        seq_no: i32,
        body: Buf<'py>,
        from_client: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let body_bytes: &[u8] = &body;
        let inner_len = 32 + body_bytes.len();
        let pad_len = (16 - ((inner_len + 12) % 16)) % 16 + 12;
        let padded_len = inner_len + pad_len;

        PyBytes::new_bound_with(py, 24 + padded_len, |out| {
            let (header, ct_out) = out.split_at_mut(24);
            header[..8].copy_from_slice(&self.key_id_bytes);
            ct_out[0..8].copy_from_slice(&salt.to_le_bytes());
            ct_out[8..16].copy_from_slice(&session_id.to_le_bytes());
            ct_out[16..24].copy_from_slice(&msg_id.to_le_bytes());
            ct_out[24..28].copy_from_slice(&seq_no.to_le_bytes());
            ct_out[28..32].copy_from_slice(&(body_bytes.len() as u32).to_le_bytes());
            ct_out[32..inner_len].copy_from_slice(body_bytes);
            getrandom::getrandom(&mut ct_out[inner_len..])
                .map_err(|e| PyValueError::new_err(format!("RNG error: {e}")))?;

            let mut run = || {
                let msg_key = compute_msg_key_core(&self.key, ct_out, from_client);
                header[8..24].copy_from_slice(&msg_key);
                let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(&self.key, &msg_key, from_client);
                ige256_encrypt_in_place(ct_out, &aes_key, &aes_iv);
                aes_key.zeroize();
                aes_iv.zeroize();
            };
            if padded_len >= GIL_RELEASE_THRESHOLD {
                py.allow_threads(run);
            } else {
                run();
            }
            Ok(())
        })
    }

    /// Decrypt, verify msg_key, and unpack (salt, session_id, msg_id, seq_no, body).
    #[pyo3(signature = (packet, from_client = false))]
    fn open_wire_message<'py>(
        &self,
        py: Python<'py>,
        packet: Buf<'py>,
        from_client: bool,
    ) -> PyResult<(i64, u64, i64, i32, Bound<'py, PyBytes>)> {
        let pkt: &[u8] = &packet;
        if pkt.len() < 24 + 32 + 16 {
            return Err(PyValueError::new_err("MTProto wire packet too short"));
        }
        if !ct_eq_8(&self.key_id_bytes, &pkt[..8]) {
            return Err(PyValueError::new_err("auth_key_id mismatch"));
        }
        let msg_key = &pkt[8..24];
        let ciphertext = &pkt[24..];
        if ciphertext.len() % 16 != 0 {
            return Err(PyValueError::new_err("Ciphertext length is not a multiple of 16"));
        }

        let mut plain = vec![0u8; ciphertext.len()];
        let mut valid = false;
        let mut run = || {
            let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(&self.key, msg_key, from_client);
            ige256_decrypt_core(ciphertext, &aes_key, &aes_iv, &mut plain);
            aes_key.zeroize();
            aes_iv.zeroize();
            let expected = compute_msg_key_core(&self.key, &plain, from_client);
            valid = ct_eq_16(&expected, msg_key);
        };
        if ciphertext.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(run);
        } else {
            run();
        }
        if !valid {
            plain.zeroize();
            return Err(PyValueError::new_err("MTProto 2.0 msg_key verification failed"));
        }
        let salt = i64::from_le_bytes(plain[0..8].try_into().unwrap());
        let session_id = u64::from_le_bytes(plain[8..16].try_into().unwrap());
        let msg_id = i64::from_le_bytes(plain[16..24].try_into().unwrap());
        let seq_no = i32::from_le_bytes(plain[24..28].try_into().unwrap());
        let msg_len = u32::from_le_bytes(plain[28..32].try_into().unwrap()) as usize;
        if 32 + msg_len > plain.len() {
            plain.zeroize();
            return Err(PyValueError::new_err("Invalid inner msg_len in MTProto packet"));
        }
        let body_py = PyBytes::new_bound(py, &plain[32..32 + msg_len]);
        plain.zeroize();
        Ok((salt, session_id, msg_id, seq_no, body_py))
    }
}

#[pyfunction]
fn factorize_pq(pq: u64) -> PyResult<(u64, u64)> {
    factorize_pq_core(pq).map_err(PyValueError::new_err)
}

#[pyfunction]
fn ige256_encrypt<'py>(
    py: Python<'py>,
    data: Buf<'py>,
    key: Buf<'py>,
    iv: Buf<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let data: &[u8] = &data;
    let key: &[u8] = &key;
    let iv: &[u8] = &iv;
    validate_ige_args(data, key, iv)?;
    PyBytes::new_bound_with(py, data.len(), |out| {
        if data.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(|| ige256_encrypt_core(data, key, iv, out));
        } else {
            ige256_encrypt_core(data, key, iv, out);
        }
        Ok(())
    })
}

#[pyfunction]
fn ige256_decrypt<'py>(
    py: Python<'py>,
    data: Buf<'py>,
    key: Buf<'py>,
    iv: Buf<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let data: &[u8] = &data;
    let key: &[u8] = &key;
    let iv: &[u8] = &iv;
    validate_ige_args(data, key, iv)?;
    PyBytes::new_bound_with(py, data.len(), |out| {
        if data.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(|| ige256_decrypt_core(data, key, iv, out));
        } else {
            ige256_decrypt_core(data, key, iv, out);
        }
        Ok(())
    })
}

#[pyfunction]
#[pyo3(signature = (data, key, iv, offset = 0))]
fn ctr256_crypt<'py>(
    py: Python<'py>,
    data: Buf<'py>,
    key: Buf<'py>,
    iv: Buf<'py>,
    offset: u64,
) -> PyResult<Bound<'py, PyBytes>> {
    let data: &[u8] = &data;
    let key: &[u8] = &key;
    let iv: &[u8] = &iv;
    validate_key(key)?;
    if iv.len() != 16 {
        return Err(PyValueError::new_err(format!(
            "AES-256-CTR IV must be 16 bytes, got {}",
            iv.len()
        )));
    }
    PyBytes::new_bound_with(py, data.len(), |out| {
        if data.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(|| ctr256_crypt_core(data, key, iv, offset, out));
        } else {
            ctr256_crypt_core(data, key, iv, offset, out);
        }
        Ok(())
    })
}

#[pyfunction]
fn cbc256_encrypt<'py>(
    py: Python<'py>,
    data: Buf<'py>,
    key: Buf<'py>,
    iv: Buf<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let data: &[u8] = &data;
    let key: &[u8] = &key;
    let iv: &[u8] = &iv;
    validate_cbc_args(data, key, iv)?;
    PyBytes::new_bound_with(py, data.len(), |out| {
        if data.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(|| cbc256_encrypt_core(data, key, iv, out));
        } else {
            cbc256_encrypt_core(data, key, iv, out);
        }
        Ok(())
    })
}

#[pyfunction]
fn cbc256_decrypt<'py>(
    py: Python<'py>,
    data: Buf<'py>,
    key: Buf<'py>,
    iv: Buf<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    let data: &[u8] = &data;
    let key: &[u8] = &key;
    let iv: &[u8] = &iv;
    validate_cbc_args(data, key, iv)?;
    PyBytes::new_bound_with(py, data.len(), |out| {
        if data.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(|| cbc256_decrypt_core(data, key, iv, out));
        } else {
            cbc256_decrypt_core(data, key, iv, out);
        }
        Ok(())
    })
}

#[pyfunction]
#[pyo3(signature = (auth_key, padded_plaintext, from_client = true))]
fn compute_msg_key<'py>(
    py: Python<'py>,
    auth_key: Buf<'py>,
    padded_plaintext: Buf<'py>,
    from_client: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let auth_key: &[u8] = &auth_key;
    let padded_plaintext: &[u8] = &padded_plaintext;
    validate_auth_key(auth_key)?;
    let msg_key = if padded_plaintext.len() >= GIL_RELEASE_THRESHOLD {
        py.allow_threads(|| compute_msg_key_core(auth_key, padded_plaintext, from_client))
    } else {
        compute_msg_key_core(auth_key, padded_plaintext, from_client)
    };
    Ok(PyBytes::new_bound(py, &msg_key))
}

#[pyfunction]
#[pyo3(signature = (auth_key, msg_key, from_client = true))]
fn mtproto2_kdf<'py>(
    py: Python<'py>,
    auth_key: Buf<'py>,
    msg_key: Buf<'py>,
    from_client: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let auth_key: &[u8] = &auth_key;
    let msg_key: &[u8] = &msg_key;
    validate_auth_key(auth_key)?;
    if msg_key.len() != 16 {
        return Err(PyValueError::new_err(format!(
            "msg_key must be 16 bytes, got {}",
            msg_key.len()
        )));
    }
    let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(auth_key, msg_key, from_client);
    let key_py = PyBytes::new_bound(py, &aes_key);
    let iv_py = PyBytes::new_bound(py, &aes_iv);
    aes_key.zeroize();
    aes_iv.zeroize();
    Ok((key_py, iv_py))
}

/// Fused MTProto 2.0 packet encryption: computes `msg_key`, runs `mtproto2_kdf`
/// without exposing `aes_key`/`aes_iv` to Python heap, and encrypts via AES-256-IGE.
#[pyfunction]
#[pyo3(signature = (auth_key, padded_plaintext, from_client = true))]
fn mtproto2_encrypt_packet<'py>(
    py: Python<'py>,
    auth_key: Buf<'py>,
    padded_plaintext: Buf<'py>,
    from_client: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let auth_key: &[u8] = &auth_key;
    let padded_plaintext: &[u8] = &padded_plaintext;
    validate_auth_key(auth_key)?;
    if padded_plaintext.len() % 16 != 0 {
        return Err(PyValueError::new_err(format!(
            "MTProto 2.0 padded_plaintext length must be a multiple of 16, got {}",
            padded_plaintext.len()
        )));
    }
    let mut msg_key = [0u8; 16];
    let ciphertext = PyBytes::new_bound_with(py, padded_plaintext.len(), |out| {
        let mut run = || {
            msg_key = compute_msg_key_core(auth_key, padded_plaintext, from_client);
            let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(auth_key, &msg_key, from_client);
            ige256_encrypt_core(padded_plaintext, &aes_key, &aes_iv, out);
            aes_key.zeroize();
            aes_iv.zeroize();
        };
        if padded_plaintext.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(run);
        } else {
            run();
        }
        Ok(())
    })?;
    Ok((PyBytes::new_bound(py, &msg_key), ciphertext))
}

/// Fused MTProto 2.0 packet decryption: runs `mtproto2_kdf` in Rust stack memory,
/// decrypts via AES-256-IGE, and verifies `msg_key` in constant time before returning plaintext.
#[pyfunction]
#[pyo3(signature = (auth_key, msg_key, ciphertext, from_client = false))]
fn mtproto2_decrypt_packet<'py>(
    py: Python<'py>,
    auth_key: Buf<'py>,
    msg_key: Buf<'py>,
    ciphertext: Buf<'py>,
    from_client: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let auth_key: &[u8] = &auth_key;
    let msg_key: &[u8] = &msg_key;
    let ciphertext: &[u8] = &ciphertext;
    validate_auth_key(auth_key)?;
    if msg_key.len() != 16 {
        return Err(PyValueError::new_err(format!(
            "msg_key must be 16 bytes, got {}",
            msg_key.len()
        )));
    }
    if ciphertext.len() % 16 != 0 {
        return Err(PyValueError::new_err(format!(
            "MTProto 2.0 ciphertext length must be a multiple of 16, got {}",
            ciphertext.len()
        )));
    }
    PyBytes::new_bound_with(py, ciphertext.len(), |out| {
        let mut valid = false;
        let mut run = || {
            let (mut aes_key, mut aes_iv) = mtproto2_kdf_core(auth_key, msg_key, from_client);
            ige256_decrypt_core(ciphertext, &aes_key, &aes_iv, out);
            aes_key.zeroize();
            aes_iv.zeroize();
            let expected = compute_msg_key_core(auth_key, out, from_client);
            valid = ct_eq_16(&expected, msg_key);
        };
        if ciphertext.len() >= GIL_RELEASE_THRESHOLD {
            py.allow_threads(run);
        } else {
            run();
        }
        if !valid {
            out.zeroize();
            return Err(PyValueError::new_err("MTProto 2.0 msg_key verification failed"));
        }
        Ok(())
    })
}


/// Stateful AES-256-CTR stream cipher for Obfuscated2 / FakeTLS transports.
#[pyclass(module = "shircrypt._shircrypt")]
struct Ctr256Stream {
    cipher: Aes256Ctr,
}

#[pymethods]
impl Ctr256Stream {
    #[new]
    fn new(key: Buf<'_>, iv: Buf<'_>) -> PyResult<Self> {
        let k: &[u8] = &key;
        let v: &[u8] = &iv;
        validate_key(k)?;
        if v.len() != 16 {
            return Err(PyValueError::new_err(format!("AES-256-CTR IV must be 16 bytes, got {}", v.len())));
        }
        let cipher = Aes256Ctr::new_from_slices(k, v)
            .map_err(|_| PyValueError::new_err("Invalid CTR key/iv"))?;
        Ok(Self { cipher })
    }

    fn update<'py>(&mut self, py: Python<'py>, data: Buf<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let src: &[u8] = &data;
        PyBytes::new_bound_with(py, src.len(), |out| {
            out.copy_from_slice(src);
            self.cipher.apply_keystream(out);
            Ok(())
        })
    }
}

/// Fast Rust binary writer for MTProto Type Language (TL).
#[pyclass(module = "shircrypt._shircrypt")]
struct TLBinaryWriter {
    buf: Vec<u8>,
}

#[pymethods]
impl TLBinaryWriter {
    #[new]
    #[pyo3(signature = (capacity = 256))]
    fn new(capacity: usize) -> Self {
        Self { buf: Vec::with_capacity(capacity) }
    }

    fn write_int(&mut self, val: i32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_uint(&mut self, val: u32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_long(&mut self, val: i64) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_double(&mut self, val: f64) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_bool(&mut self, val: bool) {
        let cid: u32 = if val { 0x997275B5 } else { 0xBC799737 };
        self.buf.extend_from_slice(&cid.to_le_bytes());
    }

    fn write_raw(&mut self, data: Buf<'_>) {
        self.buf.extend_from_slice(&data);
    }

    fn write_bytes(&mut self, data: Buf<'_>) -> PyResult<()> {
        let b: &[u8] = &data;
        let len = b.len();
        if len >= (1 << 24) {
            return Err(PyValueError::new_err(format!(
                "TL bytes length {len} exceeds 24-bit maximum (16777215)"
            )));
        }
        let header_len = if len < 254 {
            self.buf.push(len as u8);
            1
        } else {
            self.buf.push(254);
            self.buf.extend_from_slice(&(len as u32).to_le_bytes()[..3]);
            4
        };
        self.buf.extend_from_slice(b);
        let pad = (4 - ((header_len + len) % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
        Ok(())
    }

    fn write_string(&mut self, text: &str) -> PyResult<()> {
        let b = text.as_bytes();
        let len = b.len();
        if len >= (1 << 24) {
            return Err(PyValueError::new_err(format!(
                "TL string length {len} exceeds 24-bit maximum (16777215)"
            )));
        }
        let header_len = if len < 254 {
            self.buf.push(len as u8);
            1
        } else {
            self.buf.push(254);
            self.buf.extend_from_slice(&(len as u32).to_le_bytes()[..3]);
            4
        };
        self.buf.extend_from_slice(b);
        let pad = (4 - ((header_len + len) % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
        Ok(())
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &self.buf)
    }
}

/// Fast Rust binary reader for MTProto Type Language (TL).
#[pyclass(module = "shircrypt._shircrypt")]
struct TLBinaryReader {
    data: Vec<u8>,
    pos: usize,
}

#[pymethods]
impl TLBinaryReader {
    #[new]
    fn new(data: Buf<'_>) -> Self {
        Self { data: data.to_vec(), pos: 0 }
    }

    #[getter]
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_raw<'py>(&mut self, py: Python<'py>, n: usize) -> PyResult<Bound<'py, PyBytes>> {
        if n > self.data.len() - self.pos {
            return Err(PyValueError::new_err("Unexpected EOF in TLBinaryReader"));
        }
        let out = PyBytes::new_bound(py, &self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(out)
    }

    fn read_int(&mut self) -> PyResult<i32> {
        if self.pos + 4 > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading int"));
        }
        let v = i32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_uint(&mut self) -> PyResult<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading uint"));
        }
        let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_long(&mut self) -> PyResult<i64> {
        if self.pos + 8 > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading long"));
        }
        let v = i64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn read_double(&mut self) -> PyResult<f64> {
        if self.pos + 8 > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading double"));
        }
        let v = f64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn read_bool(&mut self) -> PyResult<bool> {
        let cid = self.read_uint()?;
        match cid {
            0x997275B5 => Ok(true),
            0xBC799737 => Ok(false),
            _ => Err(PyValueError::new_err(format!("Invalid TL Bool constructor: 0x{cid:08x}"))),
        }
    }

    fn read_bytes<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        if self.pos >= self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL bytes length"));
        }
        let first = self.data[self.pos];
        let (len, hdr_len) = if first < 254 {
            self.pos += 1;
            (first as usize, 1usize)
        } else {
            if self.pos + 4 > self.data.len() {
                return Err(PyValueError::new_err("Unexpected EOF reading extended TL bytes length"));
            }
            let l = (self.data[self.pos + 1] as usize)
                | ((self.data[self.pos + 2] as usize) << 8)
                | ((self.data[self.pos + 3] as usize) << 16);
            self.pos += 4;
            (l, 4usize)
        };
        if self.pos + len > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL bytes payload"));
        }
        let out = PyBytes::new_bound(py, &self.data[self.pos..self.pos + len]);
        let pad = (4 - ((hdr_len + len) % 4)) % 4;
        if self.pos + len + pad > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL bytes padding"));
        }
        self.pos += len + pad;
        Ok(out)
    }

    fn read_string(&mut self) -> PyResult<String> {
        if self.pos >= self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL string length"));
        }
        let first = self.data[self.pos];
        let (len, hdr_len) = if first < 254 {
            self.pos += 1;
            (first as usize, 1usize)
        } else {
            if self.pos + 4 > self.data.len() {
                return Err(PyValueError::new_err("Unexpected EOF reading extended TL string length"));
            }
            let l = (self.data[self.pos + 1] as usize)
                | ((self.data[self.pos + 2] as usize) << 8)
                | ((self.data[self.pos + 3] as usize) << 16);
            self.pos += 4;
            (l, 4usize)
        };
        if self.pos + len > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL string payload"));
        }
        let s = std::str::from_utf8(&self.data[self.pos..self.pos + len])
            .map_err(|e| PyValueError::new_err(format!("Invalid UTF-8 in TL string: {e}")))?
            .to_owned();
        let pad = (4 - ((hdr_len + len) % 4)) % 4;
        if self.pos + len + pad > self.data.len() {
            return Err(PyValueError::new_err("Unexpected EOF reading TL string padding"));
        }
        self.pos += len + pad;
        Ok(s)
    }
}

#[pymodule]
fn _shircrypt(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<NativeAuthKey>()?;
    m.add_class::<Ctr256Stream>()?;
    m.add_class::<TLBinaryWriter>()?;
    m.add_class::<TLBinaryReader>()?;
    m.add_function(wrap_pyfunction!(factorize_pq, m)?)?;
    m.add_function(wrap_pyfunction!(ige256_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(ige256_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(ctr256_crypt, m)?)?;
    m.add_function(wrap_pyfunction!(cbc256_encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(cbc256_decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(compute_msg_key, m)?)?;
    m.add_function(wrap_pyfunction!(mtproto2_kdf, m)?)?;
    m.add_function(wrap_pyfunction!(mtproto2_encrypt_packet, m)?)?;
    m.add_function(wrap_pyfunction!(mtproto2_decrypt_packet, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ige_roundtrip() {
        let key = [0x11u8; 32];
        let iv = [0x22u8; 32];
        let plain = b"0123456789abcdefFEDCBA9876543210";
        let mut ct = vec![0u8; plain.len()];
        let mut pt = vec![0u8; plain.len()];
        ige256_encrypt_core(plain, &key, &iv, &mut ct);
        assert_ne!(&ct[..], plain);
        ige256_decrypt_core(&ct, &key, &iv, &mut pt);
        assert_eq!(&pt[..], plain);

        let mut in_place = plain.to_vec();
        ige256_encrypt_in_place(&mut in_place, &key, &iv);
        assert_eq!(in_place, ct);
    }

    #[test]
    fn test_ctr_roundtrip_with_offset() {
        let key = [0x33u8; 32];
        let iv = [0x44u8; 16];
        let plain = b"Hello MTProto 2.0 CTR streaming!";
        let mut ct = vec![0u8; plain.len()];
        let mut pt = vec![0u8; plain.len()];
        ctr256_crypt_core(plain, &key, &iv, 17, &mut ct);
        ctr256_crypt_core(&ct, &key, &iv, 17, &mut pt);
        assert_eq!(&pt[..], plain);
    }

    #[test]
    fn test_cbc_roundtrip_multiblock() {
        let key = [0x55u8; 32];
        let iv = [0x66u8; 16];
        // 304 bytes = 2x 128-byte batches + 48-byte remainder
        let plain = vec![0xABu8; 304];
        let mut ct = vec![0u8; plain.len()];
        let mut pt = vec![0u8; plain.len()];
        cbc256_encrypt_core(&plain, &key, &iv, &mut ct);
        assert_ne!(ct, plain);
        cbc256_decrypt_core(&ct, &key, &iv, &mut pt);
        assert_eq!(pt, plain);
    }

    #[test]
    fn test_mtproto2_packet_roundtrip() {
        let auth_key = [0x77u8; 256];
        let plain = vec![0xCDu8; 128];
        for from_client in [true, false] {
            let mk = compute_msg_key_core(&auth_key, &plain, from_client);
            let (k, iv) = mtproto2_kdf_core(&auth_key, &mk, from_client);
            let mut ct = vec![0u8; plain.len()];
            let mut pt = vec![0u8; plain.len()];
            ige256_encrypt_core(&plain, &k, &iv, &mut ct);
            ige256_decrypt_core(&ct, &k, &iv, &mut pt);
            assert_eq!(pt, plain);
            let mk_check = compute_msg_key_core(&auth_key, &pt, from_client);
            assert!(ct_eq_16(&mk_check, &mk));
        }
    }

    #[test]
    fn test_factorize_pq() {
        let pq = 179424673u64 * 179424691u64;
        let (p, q) = factorize_pq_core(pq).unwrap();
        assert_eq!((p, q), (179424673, 179424691));
        assert_eq!(factorize_pq_core(14).unwrap(), (2, 7));
        assert!(factorize_pq_core(1).is_err());
    }
}
