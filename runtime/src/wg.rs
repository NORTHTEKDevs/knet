// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! What WireGuard needs: X25519, BLAKE2s (hash, keyed MAC, HMAC),
//! ChaCha20-Poly1305 in place, XChaCha20-Poly1305 open and a constant-time
//! compare. All arguments are i64; a pointer is an address, a length is a count.
//!
//! X25519 and ChaCha20-Poly1305 are `ring`. ring has no BLAKE2s and no
//! XChaCha, so BLAKE2s (RFC 7693) and HChaCha20 are written here.
//! ring only offers ephemeral X25519 keys; the stored key is handed to
//! `generate` through ring's fixed "random" source, which copies it unchanged.

#![allow(deprecated)] // ring::test::rand

use ring::{aead, agreement, test::rand::FixedSliceRandom};

/// Longest block of memory any call accepts.
const MOST: i64 = 1 << 30;

unsafe fn bytes<'a>(p: i64, n: i64) -> Option<&'a [u8]> {
    if n == 0 {
        return Some(&[]);
    }
    if p == 0 || !(0..=MOST).contains(&n) {
        return None;
    }
    Some(std::slice::from_raw_parts(p as *const u8, n as usize))
}

unsafe fn bytes_mut<'a>(p: i64, n: i64) -> Option<&'a mut [u8]> {
    if p == 0 || !(0..=MOST).contains(&n) {
        return None;
    }
    Some(std::slice::from_raw_parts_mut(p as *mut u8, n as usize))
}

unsafe fn array32(p: i64) -> Option<[u8; 32]> {
    bytes(p, 32)?.try_into().ok()
}

/// Zeroing the compiler may not remove.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// --- X25519 ------------------------------------------------------------------

fn private(key: &[u8; 32]) -> Option<agreement::EphemeralPrivateKey> {
    agreement::EphemeralPrivateKey::generate(&agreement::X25519, &FixedSliceRandom { bytes: key }).ok()
}

/// out32 = the public key of priv32. 1 done, 0 bad argument.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_public_key(priv32: i64, out32: i64) -> i64 {
    let (Some(mut key), Some(out)) = (array32(priv32), bytes_mut(out32, 32)) else { return 0 };
    let made = private(&key).and_then(|p| p.compute_public_key().ok());
    wipe(&mut key);
    match made {
        Some(p) => {
            out.copy_from_slice(p.as_ref());
            1
        }
        None => 0,
    }
}

/// out32 = X25519(priv32, pub32). 1 done; 0 bad argument or an all-zero result
/// (a public key of small order), and then out32 is zeros.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_shared(priv32: i64, pub32: i64, out32: i64) -> i64 {
    let (Some(mut key), Some(peer)) = (array32(priv32), array32(pub32)) else { return 0 };
    let Some(out) = bytes_mut(out32, 32) else { return 0 };
    let done = private(&key).is_some_and(|p| {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
        // ring refuses an all-zero result itself
        agreement::agree_ephemeral(p, &peer, |shared| out.copy_from_slice(shared)).is_ok()
    });
    wipe(&mut key);
    if !done {
        wipe(out);
    }
    done as i64
}

// --- BLAKE2s -----------------------------------------------------------------

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2s {
    h: [u32; 8],
    block: [u8; 64],
    fill: usize,
    total: u64,
    out: usize,
}

impl Blake2s {
    /// out 1..=32, key 0..=32 bytes.
    fn new(out: usize, key: &[u8]) -> Self {
        let mut s = Blake2s { h: IV, block: [0; 64], fill: 0, total: 0, out };
        s.h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ out as u32;
        if !key.is_empty() {
            s.block[..key.len()].copy_from_slice(key);
            s.fill = 64;
        }
        s
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            // the last block is kept back: it is compressed with the final flag
            if self.fill == 64 {
                self.total += 64;
                self.compress(false);
                self.fill = 0;
            }
            let n = data.len().min(64 - self.fill);
            self.block[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
        }
    }

    fn finish(mut self) -> [u8; 32] {
        self.total += self.fill as u64;
        self.block[self.fill..].fill(0);
        self.compress(true);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out[self.out..].fill(0);
        wipe(&mut self.block);
        out
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes(self.block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.total as u32;
        v[13] ^= (self.total >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        macro_rules! g {
            ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {
                v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
                v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
                v[$c] = v[$c].wrapping_add(v[$d]);
                v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
                v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
                v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
                v[$c] = v[$c].wrapping_add(v[$d]);
                v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
            };
        }
        for s in SIGMA.iter() {
            g!(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g!(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g!(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g!(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g!(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g!(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g!(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g!(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// out32 = BLAKE2s-256(a || b). Either part may be empty. 1 done, 0 bad.
/// out32 may be the same memory as a or b.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_hash(a: i64, a_len: i64, b: i64, b_len: i64, out32: i64) -> i64 {
    let (Some(a), Some(b)) = (bytes(a, a_len), bytes(b, b_len)) else { return 0 };
    let mut s = Blake2s::new(32, &[]);
    s.update(a);
    s.update(b);
    let digest = s.finish();
    let Some(out) = bytes_mut(out32, 32) else { return 0 };
    out.copy_from_slice(&digest);
    1
}

/// out16 = keyed BLAKE2s with a 16 byte result (mac1, mac2). key 1..=32 bytes.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_mac(key: i64, key_len: i64, data: i64, len: i64, out16: i64) -> i64 {
    if !(1..=32).contains(&key_len) {
        return 0;
    }
    let (Some(key), Some(data)) = (bytes(key, key_len), bytes(data, len)) else { return 0 };
    let mut s = Blake2s::new(16, key);
    s.update(data);
    let digest = s.finish();
    let Some(out) = bytes_mut(out16, 16) else { return 0 };
    out.copy_from_slice(&digest[..16]);
    1
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut pad = [0u8; 64];
    if key.len() > 64 {
        let mut s = Blake2s::new(32, &[]);
        s.update(key);
        pad[..32].copy_from_slice(&s.finish());
    } else {
        pad[..key.len()].copy_from_slice(key);
    }
    pad.iter_mut().for_each(|x| *x ^= 0x36);
    let mut s = Blake2s::new(32, &[]);
    s.update(&pad);
    s.update(data);
    let mut inner = s.finish();
    pad.iter_mut().for_each(|x| *x ^= 0x36 ^ 0x5c);
    let mut s = Blake2s::new(32, &[]);
    s.update(&pad);
    s.update(&inner);
    let out = s.finish();
    wipe(&mut pad);
    wipe(&mut inner);
    out
}

/// out32 = HMAC-BLAKE2s(key, data). out32 may be the same memory as either.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_hmac(key: i64, key_len: i64, data: i64, len: i64, out32: i64) -> i64 {
    let (Some(key), Some(data)) = (bytes(key, key_len), bytes(data, len)) else { return 0 };
    let mut digest = hmac(key, data);
    let Some(out) = bytes_mut(out32, 32) else { return 0 };
    out.copy_from_slice(&digest);
    wipe(&mut digest);
    1
}

// --- ChaCha20-Poly1305 -------------------------------------------------------

fn key(k: &[u8]) -> Option<aead::LessSafeKey> {
    aead::UnboundKey::new(&aead::CHACHA20_POLY1305, k).ok().map(aead::LessSafeKey::new)
}

/// WireGuard's nonce: four zero bytes, then the counter, low byte first.
fn nonce(counter: u64) -> aead::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    aead::Nonce::assume_unique_for_key(n)
}

/// Encrypts buf[0..len] in place and writes the 16 byte tag at buf+len, so buf
/// needs len+16 bytes. `ad` must not overlap buf. len+16, or -1.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_seal(key32: i64, counter: i64, buf: i64, len: i64, ad: i64, ad_len: i64) -> i64 {
    if !(0..=MOST - 16).contains(&len) {
        return -1;
    }
    let (Some(k), Some(ad)) = (bytes(key32, 32), bytes(ad, ad_len)) else { return -1 };
    let (Some(k), Some(all)) = (key(k), bytes_mut(buf, len + 16)) else { return -1 };
    let (text, tag) = all.split_at_mut(len as usize);
    match k.seal_in_place_separate_tag(nonce(counter as u64), aead::Aad::from(ad), text) {
        Ok(t) => {
            tag.copy_from_slice(t.as_ref());
            len + 16
        }
        Err(_) => -1,
    }
}

/// Opens buf[0..len] (ciphertext then tag) in place. `ad` must not overlap buf.
/// The plaintext length, or -1; after -1 the buffer holds nothing of use.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_open(key32: i64, counter: i64, buf: i64, len: i64, ad: i64, ad_len: i64) -> i64 {
    if len < 16 {
        return -1;
    }
    let (Some(k), Some(ad)) = (bytes(key32, 32), bytes(ad, ad_len)) else { return -1 };
    let (Some(k), Some(all)) = (key(k), bytes_mut(buf, len)) else { return -1 };
    match k.open_in_place(nonce(counter as u64), aead::Aad::from(ad), all) {
        Ok(plain) => plain.len() as i64,
        Err(_) => -1,
    }
}

// --- XChaCha20-Poly1305 (cookie reply) ---------------------------------------

fn hchacha20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let word = |b: &[u8], i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    let mut x = [0u32; 16];
    x[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        x[4 + i] = word(key, i);
    }
    for i in 0..4 {
        x[12 + i] = word(input, i);
    }
    macro_rules! q {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
        };
    }
    for _ in 0..10 {
        q!(0, 4, 8, 12);
        q!(1, 5, 9, 13);
        q!(2, 6, 10, 14);
        q!(3, 7, 11, 15);
        q!(0, 5, 10, 15);
        q!(1, 6, 11, 12);
        q!(2, 7, 8, 13);
        q!(3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, w) in x[..4].iter().chain(&x[12..]).enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Opens buf[0..len] in place under a 24 byte nonce. Plaintext length, or -1.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_xopen(key32: i64, nonce24: i64, buf: i64, len: i64, ad: i64, ad_len: i64) -> i64 {
    if len < 16 {
        return -1;
    }
    let (Some(mut k), Some(n)) = (array32(key32), bytes(nonce24, 24)) else { return -1 };
    let (Some(ad), Some(all)) = (bytes(ad, ad_len), bytes_mut(buf, len)) else { return -1 };
    let mut sub = hchacha20(&k, n[..16].try_into().unwrap());
    let mut short = [0u8; 12];
    short[4..].copy_from_slice(&n[16..]);
    let got = key(&sub).and_then(|key| {
        let nonce = aead::Nonce::assume_unique_for_key(short);
        key.open_in_place(nonce, aead::Aad::from(ad), all).ok().map(|p| p.len() as i64)
    });
    wipe(&mut k);
    wipe(&mut sub);
    got.unwrap_or(-1)
}

// --- compare -----------------------------------------------------------------

/// 1: the n bytes are the same. The time taken does not depend on where they
/// differ.
#[no_mangle]
pub unsafe extern "C" fn kryos_wg_same(a: i64, b: i64, n: i64) -> i64 {
    let (Some(a), Some(b)) = (bytes(a, n), bytes(b, n)) else { return 0 };
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    (std::hint::black_box(diff) == 0) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn p(b: &[u8]) -> i64 {
        b.as_ptr() as i64
    }

    fn hash(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        assert_eq!(unsafe { kryos_wg_hash(p(data), data.len() as i64, 0, 0, p(&out)) }, 1);
        out.truncate(32);
        out
    }

    // RFC 7693 appendix B
    #[test]
    fn blake2s_abc() {
        assert_eq!(hash(b"abc"), hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"));
        assert_eq!(hash(b""), hex("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"));
    }

    // RFC 7693 appendix E: every output and key length the self test covers
    #[test]
    fn blake2s_selftest() {
        fn seq(len: usize, seed: u32) -> Vec<u8> {
            let (mut a, mut b) = (0xDEAD4BADu32.wrapping_mul(seed), 1u32);
            (0..len)
                .map(|_| {
                    let t = a.wrapping_add(b);
                    a = b;
                    b = t;
                    (t >> 24) as u8
                })
                .collect()
        }
        let mut all = Blake2s::new(32, &[]);
        for out in [16usize, 20, 28, 32] {
            for len in [0usize, 3, 64, 65, 255, 1024] {
                let data = seq(len, len as u32);
                let mut s = Blake2s::new(out, &[]);
                s.update(&data);
                all.update(&s.finish()[..out]);
                let mut s = Blake2s::new(out, &seq(out, out as u32));
                s.update(&data);
                all.update(&s.finish()[..out]);
            }
        }
        assert_eq!(all.finish().to_vec(), hex("6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"));
    }

    // RFC 7748 section 6.1 and 5.2 (the second input has the top bit set)
    #[test]
    fn x25519() {
        let a = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bp = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let out = vec![0u8; 32];
        unsafe {
            assert_eq!(kryos_wg_public_key(p(&a), p(&out)), 1);
            assert_eq!(out, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
            assert_eq!(kryos_wg_shared(p(&a), p(&bp), p(&out)), 1);
            assert_eq!(out, hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
            let k = hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
            let u = hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
            assert_eq!(kryos_wg_shared(p(&k), p(&u), p(&out)), 1);
            assert_eq!(out, hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));
            // small order points give all zeros
            for low in ["00", "01"] {
                let mut point = hex(low);
                point.resize(32, 0);
                assert_eq!(kryos_wg_shared(p(&a), p(&point), p(&out)), 0);
                assert_eq!(out, vec![0u8; 32]);
            }
        }
    }

    // Round trip, tamper, wrong counter. ChaCha20-Poly1305 itself is ring; a
    // published vector goes through xopen below, and test/wg talks to another
    // implementation.
    #[test]
    fn seal_open() {
        let k = [7u8; 32];
        let mut buf = b"hello wireguard".to_vec();
        let n = buf.len() as i64;
        buf.resize(buf.len() + 16, 0);
        unsafe {
            assert_eq!(kryos_wg_seal(p(&k), 5, p(&buf), n, 0, 0), n + 16);
            let sealed = buf.clone();
            assert_eq!(kryos_wg_open(p(&k), 6, p(&buf), n + 16, 0, 0), -1);
            buf.copy_from_slice(&sealed);
            buf[0] ^= 1;
            assert_eq!(kryos_wg_open(p(&k), 5, p(&buf), n + 16, 0, 0), -1);
            buf.copy_from_slice(&sealed);
            assert_eq!(kryos_wg_open(p(&k), 5, p(&buf), n + 16, 0, 0), n);
            assert_eq!(&buf[..n as usize], b"hello wireguard");
            assert_eq!(kryos_wg_open(p(&k), 5, p(&buf), 15, 0, 0), -1);
            assert_eq!(kryos_wg_seal(p(&k), 0, p(&buf), -1, 0, 0), -1);
        }
    }

    // draft-irtf-cfrg-xchacha-03, 2.2.1 and A.3.1
    #[test]
    fn xchacha() {
        let k: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let n: [u8; 16] = hex("000000090000004a0000000031415927").try_into().unwrap();
        assert_eq!(
            hchacha20(&k, &n).to_vec(),
            hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        );
        let k = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let n = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let ad = hex("50515253c0c1c2c3c4c5c6c7");
        let buf = hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
             21f9664c97637da9768812f615c68b13b52e
             c0875924c1c7987947deafd8780acf49",
        );
        let got = unsafe { kryos_wg_xopen(p(&k), p(&n), p(&buf), buf.len() as i64, p(&ad), ad.len() as i64) };
        assert_eq!(got, buf.len() as i64 - 16);
        assert!(buf.starts_with(b"Ladies and Gentlemen of the class of '99"));
    }

    #[test]
    fn same_and_bad_arguments() {
        unsafe {
            assert_eq!(kryos_wg_same(p(b"abcd"), p(b"abcd"), 4), 1);
            assert_eq!(kryos_wg_same(p(b"abcd"), p(b"abce"), 4), 0);
            assert_eq!(kryos_wg_same(0, 0, 4), 0);
            assert_eq!(kryos_wg_hash(0, 4, 0, 0, 0), 0);
            assert_eq!(kryos_wg_mac(p(b"k"), 33, 0, 0, 0), 0);
        }
    }
}
