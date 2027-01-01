// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
// Written for knet. The certificate rules aim to behave as OpenVPN 2.6.14
// does, and names are written as OpenSSL prints them. No code of either is
// copied or translated here. MD5 follows RFC 1321, HMAC RFC 2104, and the
// key derivation of TLS 1.0 RFC 2246.

//! What OpenVPN needs: a TLS client without a socket whose certificate rules are
//! OpenVPN's, AEAD, AES-CBC, AES-CTR and HMAC behind key handles, and the key
//! derivation of TLS 1.0. All arguments are i64; a pointer is an address, a
//! length is a count. Every handle is checked, every length is limited, and a
//! panic ends at the border as an error value.
//!
//! AES-GCM (128, 256), ChaCha20-Poly1305 and HMAC are `ring`; AES-192-GCM, CBC
//! and CTR are RustCrypto, because ring does not have them. TLS is rustls with
//! ring. MD5 (RFC 1321) is written here: only the old key derivation uses it.
//!
//! Key handles are overwritten with zeros when they are freed. The private key
//! of a client certificate lives inside rustls and ring, which do not do that.

use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, RwLock};

use aes::cipher::{
    array::Array, consts::U12, consts::U16, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt,
    BlockModeEncrypt, InnerIvInit, KeyInit, StreamCipherCore,
};
use aes_gcm::{aead::AeadInOut, AesGcm};
use ring::{aead, hmac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as provider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    pem::{PemObject, SectionKind},
    CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, TrustAnchor, UnixTime,
};
use rustls::{CertificateError, DigitallySignedStruct, OtherError, SignatureScheme};
use std::io::{BufRead, Write};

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
    if n == 0 {
        return Some(&mut []);
    }
    if p == 0 || !(0..=MOST).contains(&n) {
        return None;
    }
    Some(std::slice::from_raw_parts_mut(p as *mut u8, n as usize))
}

unsafe fn array<'a, const N: usize>(p: i64) -> Option<&'a [u8; N]> {
    bytes(p, N as i64)?.try_into().ok()
}

/// Zeroing the compiler may not remove.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// No panic may leave a function that C or Kryos called.
fn guard(bad: i64, body: impl FnOnce() -> i64) -> i64 {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or(bad)
}

/// A value without pointers of its own whose memory is overwritten when it goes.
struct Secret<T>(ManuallyDrop<T>);

impl<T> Secret<T> {
    fn new(v: T) -> Self {
        Secret(ManuallyDrop::new(v))
    }
}

impl<T> std::ops::Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> Drop for Secret<T> {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.0);
            let p = std::ptr::addr_of_mut!(self.0) as *mut u8;
            wipe(std::slice::from_raw_parts_mut(p, std::mem::size_of::<T>()));
        }
    }
}

// --- handles -----------------------------------------------------------------

enum Thing {
    Aead(Secret<Aead>),
    Seal(Secret<Encrypt>),
    Open(Secret<Decrypt>),
    Stream(Secret<Encrypt>),
    Mac(Secret<hmac::Key>),
    Conf(Arc<rustls::ClientConfig>),
    Tls(Arc<Mutex<Tls>>),
}

struct Slot {
    turn: i64,
    thing: Option<Box<Thing>>,
}

/// A handle is turn << 16 | place. The turn of a place grows with every use of
/// it, so a handle that was freed never means something else later.
static TABLE: RwLock<Vec<Slot>> = RwLock::new(Vec::new());
const PLACES: usize = 1 << 16;

fn put(thing: Thing) -> i64 {
    let thing = Box::new(thing);
    let mut t = TABLE.write().unwrap_or_else(|e| e.into_inner());
    let place = match t.iter().position(|s| s.thing.is_none()) {
        Some(i) => i,
        None if t.len() < PLACES => {
            t.push(Slot { turn: 0, thing: None });
            t.len() - 1
        }
        None => return 0,
    };
    let s = &mut t[place];
    s.turn += 1;
    s.thing = Some(thing);
    s.turn << 16 | place as i64
}

fn with<R>(h: i64, use_it: impl FnOnce(&Thing) -> Option<R>) -> Option<R> {
    if h <= 0 {
        return None;
    }
    let t = TABLE.read().unwrap_or_else(|e| e.into_inner());
    let s = t.get(h as usize & (PLACES - 1))?;
    if s.turn != h >> 16 {
        return None;
    }
    use_it(s.thing.as_deref()?)
}

fn take_out(h: i64) -> Option<Box<Thing>> {
    if h <= 0 {
        return None;
    }
    let mut t = TABLE.write().unwrap_or_else(|e| e.into_inner());
    let s = t.get_mut(h as usize & (PLACES - 1))?;
    if s.turn != h >> 16 {
        return None;
    }
    s.thing.take()
}

/// Ends a key of any kind and overwrites it. 1 done, 0 no such handle.
#[no_mangle]
pub extern "C" fn kryos_key_free(h: i64) -> i64 {
    guard(0, || take_out(h).is_some() as i64)
}

// --- AEAD --------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum Aead {
    Ring(aead::LessSafeKey),
    Gcm192(AesGcm<aes::Aes192Enc, U12>),
}

/// kind 1: AES-GCM with a key of 16, 24 or 32 bytes. kind 2: ChaCha20-Poly1305
/// with 32. A handle, or 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_aead_key(kind: i64, key: i64, n: i64) -> i64 {
    guard(0, || {
        let Some(key) = bytes(key, n) else { return 0 };
        let made = match (kind, key.len()) {
            (1, 24) => AesGcm::new_from_slice(key).ok().map(Aead::Gcm192),
            (1, 16) => aead::UnboundKey::new(&aead::AES_128_GCM, key).ok().map(|k| Aead::Ring(aead::LessSafeKey::new(k))),
            (1, 32) => aead::UnboundKey::new(&aead::AES_256_GCM, key).ok().map(|k| Aead::Ring(aead::LessSafeKey::new(k))),
            (2, 32) => {
                aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).ok().map(|k| Aead::Ring(aead::LessSafeKey::new(k)))
            }
            _ => None,
        };
        made.map_or(0, |k| put(Thing::Aead(Secret::new(k))))
    })
}

/// Encrypts n bytes at buf in place and writes the tag. 1 done, 0 bad argument.
#[no_mangle]
pub unsafe extern "C" fn kryos_aead_seal(h: i64, nonce12: i64, ad: i64, ad_n: i64, buf: i64, n: i64, tag16: i64) -> i64 {
    guard(0, || {
        let (Some(nonce), Some(ad), Some(out)) = (array::<12>(nonce12), bytes(ad, ad_n), bytes_mut(tag16, 16)) else {
            return 0;
        };
        let Some(buf) = bytes_mut(buf, n) else { return 0 };
        with(h, |t| {
            let Thing::Aead(k) = t else { return None };
            match &**k {
                Aead::Ring(k) => {
                    let nonce = aead::Nonce::assume_unique_for_key(*nonce);
                    let tag = k.seal_in_place_separate_tag(nonce, aead::Aad::from(ad), buf).ok()?;
                    out.copy_from_slice(tag.as_ref());
                }
                Aead::Gcm192(k) => {
                    let tag = k.encrypt_inout_detached(&(*nonce).into(), ad, buf.into()).ok()?;
                    out.copy_from_slice(&tag);
                }
            }
            Some(1)
        })
        .unwrap_or(0)
    })
}

/// Checks the tag and decrypts n bytes at buf in place. 1 done; 0 not genuine,
/// and then buf is zeros.
#[no_mangle]
pub unsafe extern "C" fn kryos_aead_open(h: i64, nonce12: i64, ad: i64, ad_n: i64, buf: i64, n: i64, tag16: i64) -> i64 {
    guard(0, || {
        let (Some(nonce), Some(ad), Some(tag)) = (array::<12>(nonce12), bytes(ad, ad_n), array::<16>(tag16)) else {
            return 0;
        };
        let Some(buf) = bytes_mut(buf, n) else { return 0 };
        let good = with(h, |t| {
            let Thing::Aead(k) = t else { return None };
            match &**k {
                Aead::Ring(k) => {
                    let nonce = aead::Nonce::assume_unique_for_key(*nonce);
                    let tag = aead::Tag::from(*tag);
                    k.open_in_place_separate_tag(nonce, aead::Aad::from(ad), tag, buf, 0..).ok()?;
                }
                Aead::Gcm192(k) => {
                    k.decrypt_inout_detached(&(*nonce).into(), ad, (&mut *buf).into(), &(*tag).into()).ok()?;
                }
            }
            Some(1)
        });
        if good.is_none() {
            wipe(buf);
        }
        good.unwrap_or(0)
    })
}

// --- AES-CBC and AES-CTR -----------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum Encrypt {
    K128(aes::Aes128Enc),
    K192(aes::Aes192Enc),
    K256(aes::Aes256Enc),
}

#[allow(clippy::large_enum_variant)]
enum Decrypt {
    K128(aes::Aes128Dec),
    K192(aes::Aes192Dec),
    K256(aes::Aes256Dec),
}

impl Encrypt {
    fn new(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => aes::Aes128Enc::new_from_slice(key).ok().map(Encrypt::K128),
            24 => aes::Aes192Enc::new_from_slice(key).ok().map(Encrypt::K192),
            32 => aes::Aes256Enc::new_from_slice(key).ok().map(Encrypt::K256),
            _ => None,
        }
    }
}

fn cbc_blocks_in<C: BlockCipherEncrypt<BlockSize = U16>>(c: &C, iv: &[u8; 16], buf: &mut [u8]) {
    let (blocks, _) = Array::slice_as_chunks_mut(buf);
    cbc::Encryptor::inner_iv_init(c, &(*iv).into()).encrypt_blocks(blocks);
}

fn cbc_blocks_out<C: BlockCipherDecrypt<BlockSize = U16>>(c: &C, iv: &[u8; 16], buf: &mut [u8]) {
    let (blocks, _) = Array::slice_as_chunks_mut(buf);
    cbc::Decryptor::inner_iv_init(c, &(*iv).into()).decrypt_blocks(blocks);
}

fn ctr_stream<C: BlockCipherEncrypt<BlockSize = U16>>(c: &C, iv: &[u8; 16], buf: &mut [u8]) {
    let mode = ctr::CtrCore::<&C, ctr::flavors::Ctr128BE>::inner_iv_init(c, &(*iv).into());
    mode.apply_keystream_partial(buf.into());
}

/// An AES key of 16, 24 or 32 bytes for CBC in one direction. A handle, or 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_cbc_key(key: i64, n: i64, opening: i64) -> i64 {
    guard(0, || {
        let Some(key) = bytes(key, n) else { return 0 };
        if opening == 0 {
            return Encrypt::new(key).map_or(0, |k| put(Thing::Seal(Secret::new(k))));
        }
        let made = match key.len() {
            16 => aes::Aes128Dec::new_from_slice(key).ok().map(Decrypt::K128),
            24 => aes::Aes192Dec::new_from_slice(key).ok().map(Decrypt::K192),
            32 => aes::Aes256Dec::new_from_slice(key).ok().map(Decrypt::K256),
            _ => None,
        };
        made.map_or(0, |k| put(Thing::Open(Secret::new(k))))
    })
}

/// Pads n bytes at buf as PKCS #7 says and encrypts them in place. The length
/// with padding (n + 1 to n + 16), or -1 when it is more than room.
#[no_mangle]
pub unsafe extern "C" fn kryos_cbc_seal(h: i64, iv16: i64, buf: i64, n: i64, room: i64) -> i64 {
    guard(-1, || {
        if !(0..=MOST).contains(&n) || (n & -16) + 16 > room {
            return -1;
        }
        let all = (n & -16) + 16;
        let (Some(iv), Some(buf)) = (array::<16>(iv16), bytes_mut(buf, all)) else { return -1 };
        with(h, |t| {
            let Thing::Seal(k) = t else { return None };
            buf[n as usize..].fill((all - n) as u8);
            match &**k {
                Encrypt::K128(c) => cbc_blocks_in(c, iv, buf),
                Encrypt::K192(c) => cbc_blocks_in(c, iv, buf),
                Encrypt::K256(c) => cbc_blocks_in(c, iv, buf),
            }
            Some(all)
        })
        .unwrap_or(-1)
    })
}

/// Decrypts n bytes at buf in place. The length without padding, or -1. Only for
/// bytes whose HMAC was right: the answer says whether the padding was.
#[no_mangle]
pub unsafe extern "C" fn kryos_cbc_open(h: i64, iv16: i64, buf: i64, n: i64) -> i64 {
    guard(-1, || {
        if n <= 0 || n % 16 != 0 {
            return -1;
        }
        let (Some(iv), Some(buf)) = (array::<16>(iv16), bytes_mut(buf, n)) else { return -1 };
        with(h, |t| {
            let Thing::Open(k) = t else { return None };
            match &**k {
                Decrypt::K128(c) => cbc_blocks_out(c, iv, buf),
                Decrypt::K192(c) => cbc_blocks_out(c, iv, buf),
                Decrypt::K256(c) => cbc_blocks_out(c, iv, buf),
            }
            let pad = *buf.last()? as usize;
            if pad == 0 || pad > 16 || buf[buf.len() - pad..].iter().any(|b| *b as usize != pad) {
                return None;
            }
            Some((buf.len() - pad) as i64)
        })
        .unwrap_or(-1)
    })
}

/// An AES key of 16, 24 or 32 bytes for counter mode. A handle, or 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_ctr_key(key: i64, n: i64) -> i64 {
    guard(0, || {
        let Some(key) = bytes(key, n) else { return 0 };
        Encrypt::new(key).map_or(0, |k| put(Thing::Stream(Secret::new(k))))
    })
}

/// Encrypts or decrypts n bytes at buf in place; iv16 is the first counter, all
/// 128 bits of it count, highest byte first. 1 done, 0 bad argument.
#[no_mangle]
pub unsafe extern "C" fn kryos_ctr_xor(h: i64, iv16: i64, buf: i64, n: i64) -> i64 {
    guard(0, || {
        let (Some(iv), Some(buf)) = (array::<16>(iv16), bytes_mut(buf, n)) else { return 0 };
        with(h, |t| {
            let Thing::Stream(k) = t else { return None };
            match &**k {
                Encrypt::K128(c) => ctr_stream(c, iv, buf),
                Encrypt::K192(c) => ctr_stream(c, iv, buf),
                Encrypt::K256(c) => ctr_stream(c, iv, buf),
            }
            Some(1)
        })
        .unwrap_or(0)
    })
}

// --- HMAC --------------------------------------------------------------------

/// kind 1 SHA1, 2 SHA256, 3 SHA384, 4 SHA512. A handle, or 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_mac_key(kind: i64, key: i64, n: i64) -> i64 {
    guard(0, || {
        let Some(key) = bytes(key, n) else { return 0 };
        let kind = match kind {
            1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            2 => hmac::HMAC_SHA256,
            3 => hmac::HMAC_SHA384,
            4 => hmac::HMAC_SHA512,
            _ => return 0,
        };
        put(Thing::Mac(Secret::new(hmac::Key::new(kind, key))))
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn mac(h: i64, a: i64, an: i64, b: i64, bn: i64, c: i64, cn: i64) -> Option<hmac::Tag> {
    let parts = [bytes(a, an)?, bytes(b, bn)?, bytes(c, cn)?];
    with(h, |t| {
        let Thing::Mac(k) = t else { return None };
        let mut m = hmac::Context::with_key(k);
        for p in parts {
            m.update(p);
        }
        Some(m.sign())
    })
}

/// out = the HMAC over the three parts one after the other. Its length (20, 32,
/// 48 or 64), or 0 for a bad argument.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kryos_mac_sign(h: i64, a: i64, an: i64, b: i64, bn: i64, c: i64, cn: i64, out: i64) -> i64 {
    guard(0, || {
        let Some(tag) = mac(h, a, an, b, bn, c, cn) else { return 0 };
        let Some(out) = bytes_mut(out, tag.as_ref().len() as i64) else { return 0 };
        out.copy_from_slice(tag.as_ref());
        out.len() as i64
    })
}

/// 1 when tag (tag_n bytes, the whole HMAC) is right for the three parts. Takes
/// the same time wherever it differs.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kryos_mac_check(
    h: i64, a: i64, an: i64, b: i64, bn: i64, c: i64, cn: i64, tag: i64, tag_n: i64,
) -> i64 {
    guard(0, || {
        let (Some(want), Some(tag)) = (mac(h, a, an, b, bn, c, cn), bytes(tag, tag_n)) else { return 0 };
        same(want.as_ref(), tag) as i64
    })
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
        // keeps the compiler from leaving the loop early
        diff = std::hint::black_box(diff);
    }
    diff == 0
}

// --- MD5 and the key derivation of TLS 1.0 -----------------------------------

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af,
    0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
    0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97,
    0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

const MD5_S: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];

#[derive(Clone)]
struct Md5 {
    s: [u32; 4],
    block: [u8; 64],
    fill: usize,
    total: u64,
}

impl Md5 {
    fn new() -> Self {
        Md5 { s: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], block: [0; 64], fill: 0, total: 0 }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let n = data.len().min(64 - self.fill);
            self.block[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
            if self.fill == 64 {
                self.compress();
                self.fill = 0;
            }
        }
    }

    fn compress(&mut self) {
        let mut m = [0u32; 16];
        for (w, b) in m.iter_mut().zip(self.block.chunks_exact(4)) {
            *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        let [mut a, mut b, mut c, mut d] = self.s;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), 7 * i % 16),
            };
            let x = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(x.rotate_left(MD5_S[i / 16][i % 4]));
        }
        for (s, x) in self.s.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(x);
        }
    }

    fn finish(mut self) -> [u8; 16] {
        let bits = self.total.wrapping_mul(8).to_le_bytes();
        let pad = [0x80u8; 1];
        self.update(&pad);
        while self.fill != 56 {
            self.update(&[0]);
        }
        self.update(&bits);
        let mut out = [0u8; 16];
        for (o, w) in out.chunks_exact_mut(4).zip(self.s) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        wipe(&mut self.block);
        for w in self.s.iter_mut() {
            unsafe { std::ptr::write_volatile(w, 0) };
        }
    }
}

/// HMAC-MD5 (RFC 2104): the two hash states after the padded key.
struct MacMd5 {
    inner: Md5,
    outer: Md5,
}

impl MacMd5 {
    fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let mut h = Md5::new();
            h.update(key);
            k[..16].copy_from_slice(&h.finish());
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let (mut inner, mut outer) = (Md5::new(), Md5::new());
        k.iter_mut().for_each(|b| *b ^= 0x36);
        inner.update(&k);
        k.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
        outer.update(&k);
        wipe(&mut k);
        MacMd5 { inner, outer }
    }

    fn sign(&self, parts: &[&[u8]]) -> [u8; 16] {
        let mut i = self.inner.clone();
        for p in parts {
            i.update(p);
        }
        let mut o = self.outer.clone();
        o.update(&i.finish());
        o.finish()
    }
}

/// P_hash of RFC 2246, added to out with exclusive or.
fn p_hash<const N: usize>(mac: impl Fn(&[&[u8]]) -> [u8; N], seed: &[u8], out: &mut [u8]) {
    let mut a = mac(&[seed]);
    for piece in out.chunks_mut(N) {
        let mut b = mac(&[&a, seed]);
        for (o, x) in piece.iter_mut().zip(b) {
            *o ^= x;
        }
        wipe(&mut b);
        a = mac(&[&a]);
    }
    wipe(&mut a);
}

fn prf_tls1(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    out.fill(0);
    let half = secret.len().div_ceil(2);
    let md5 = MacMd5::new(&secret[..half]);
    p_hash(|parts| md5.sign(parts), seed, out);
    let sha1 = Secret::new(hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret[secret.len() - half..]));
    p_hash(
        |parts| {
            let mut m = hmac::Context::with_key(&sha1);
            for p in parts {
                m.update(p);
            }
            let mut tag = [0u8; 20];
            tag.copy_from_slice(m.sign().as_ref());
            tag
        },
        seed,
        out,
    );
}

/// The pseudo random function of TLS 1.0 and 1.1 (RFC 2246, section 5). seed is
/// the label followed by the seed proper. 1 done, 0 bad argument.
#[no_mangle]
pub unsafe extern "C" fn kryos_prf_tls1(secret: i64, secret_n: i64, seed: i64, seed_n: i64, out: i64, out_n: i64) -> i64 {
    guard(0, || {
        let (Some(secret), Some(seed), Some(out)) = (bytes(secret, secret_n), bytes(seed, seed_n), bytes_mut(out, out_n)) else {
            return 0;
        };
        prf_tls1(secret, seed, out);
        1
    })
}

// --- certificates ------------------------------------------------------------

/// Why TLS failed; the calls hand out the negative number.
const CA_UNREADABLE: i64 = 1;
const CERT_UNREADABLE: i64 = 2;
const KEY_UNUSABLE: i64 = 3;
const KEY_LOCKED: i64 = 4;
const KEY_OTHER: i64 = 5; // the key belongs to another certificate
const NOT_FROM_CA: i64 = 6;
const EXPIRED: i64 = 7;
const NOT_YET_VALID: i64 = 8;
const NOT_A_SERVER: i64 = 9;
const WRONG_NAME: i64 = 10;
const WITHDRAWN: i64 = 11;
const CERT_BAD: i64 = 12;
const WE_ARE_REFUSED: i64 = 13;
const NOTHING_IN_COMMON: i64 = 14;
const SERVER_LEFT: i64 = 15;
const BROKEN: i64 = 16;
const CERT_TOO_OLD_KIND: i64 = 17; // SHA-1, short keys, unknown algorithms
const LIST_UNREADABLE: i64 = 18;

#[derive(Debug)]
struct Refused(i64);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused by OpenVPN's rules ({})", self.0)
    }
}

impl std::error::Error for Refused {}

fn refused(why: i64) -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(Refused(why)))))
}

/// Steps through DER; every step checks what is left.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The next element: its tag, its contents, and all of it.
    fn next(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let all = self.0;
        let (&tag, rest) = all.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let mut n = first as usize;
        if first >= 0x80 {
            let k = first as usize & 0x7f;
            if k == 0 || k > 4 || rest.len() < k {
                return None;
            }
            n = rest[..k].iter().fold(0, |n, b| n << 8 | *b as usize);
            rest = &rest[k..];
        }
        if tag & 0x1f == 0x1f || n > rest.len() {
            return None;
        }
        self.0 = &rest[n..];
        Some((tag, &rest[..n], &all[..all.len() - self.0.len()]))
    }

    fn want(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next().filter(|x| x.0 == tag).map(|x| x.1)
    }

    /// The contents of the next element when it has this tag; else nothing is taken.
    fn maybe(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.0.first() == Some(&tag) { self.want(tag) } else { None }
    }
}

const SEQ: u8 = 0x30;
const SET: u8 = 0x31;
const INT: u8 = 2;
const BITS: u8 = 3;
const OCTETS: u8 = 4;
const OID: u8 = 6;

/// Seconds since 1970 of a UTCTime or GeneralizedTime in the form DER allows.
fn time_of((tag, text, _): (u8, &[u8], &[u8])) -> Option<i64> {
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, text.len()) {
        (0x17, 12) => {
            let y: i64 = text[..2].parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, &text[2..])
        }
        (0x18, 14) => (text[..4].parse().ok()?, &text[4..]),
        _ => return None,
    };
    let part = |i: usize| rest[i..i + 2].parse::<i64>().ok();
    let (month, day, h, m, s) = (part(0)?, part(2)?, part(4)?, part(6)?, part(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 60 {
        return None;
    }
    // days from the civil date, counted from March
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468;
    Some(((days * 24 + h) * 60 + m) * 60 + s)
}

/// An integer without leading zeros, for comparing.
fn plain(mut n: &[u8]) -> &[u8] {
    while n.len() > 1 && n[0] == 0 {
        n = &n[1..];
    }
    n
}

/// The parts of a certificate that rustls and webpki do not hand out.
struct Cert<'a> {
    version: u8,
    signed: &'a [u8],
    method: &'a [u8],
    signature: &'a [u8],
    serial: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    from: i64,
    until: i64,
    key: &'a [u8],
    usage: Option<u8>,
    purposes: Option<Vec<&'a [u8]>>,
    netscape: Option<u8>,
    strange: bool, // a critical extension we do not know
}

const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];

fn read_cert(der: &[u8]) -> Option<Cert<'_>> {
    let mut top = Der(der);
    let mut outer = Der(top.want(SEQ)?);
    let (tag, tbs, signed) = outer.next()?;
    if tag != SEQ || !top.0.is_empty() {
        return None;
    }
    let method = outer.want(SEQ)?;
    let (0, signature) = outer.want(BITS)?.split_first().map(|(a, b)| (*a, b))? else { return None };
    let mut t = Der(tbs);
    let version = match t.maybe(0xa0) {
        Some(v) => match Der(v).want(INT)? {
            [n @ 0..=2] => n + 1,
            _ => return None,
        },
        None => 1,
    };
    let serial = plain(t.want(INT)?);
    t.want(SEQ)?;
    let (SEQ, _, issuer) = t.next()? else { return None };
    let mut dates = Der(t.want(SEQ)?);
    let (from, until) = (time_of(dates.next()?)?, time_of(dates.next()?)?);
    let (SEQ, _, subject) = t.next()? else { return None };
    let (SEQ, _, key) = t.next()? else { return None };
    t.maybe(0x81);
    t.maybe(0x82);
    let mut c = Cert {
        version,
        signed,
        method,
        signature,
        serial,
        issuer,
        subject,
        from,
        until,
        key,
        usage: None,
        purposes: None,
        netscape: None,
        strange: false,
    };
    if let Some(list) = t.maybe(0xa3) {
        let mut list = Der(Der(list).want(SEQ)?);
        while !list.0.is_empty() {
            let mut e = Der(list.want(SEQ)?);
            let id = e.want(OID)?;
            let critical = e.maybe(1).is_some_and(|b| b != [0]);
            let value = e.want(OCTETS)?;
            let bits = || Some(Der(value).want(BITS)?.get(1).copied().unwrap_or(0));
            match id {
                [0x55, 0x1d, 15] => c.usage = Some(bits()?),
                [0x60, 0x86, 0x48, 1, 0x86, 0xf8, 0x42, 1, 1] => c.netscape = Some(bits()?),
                [0x55, 0x1d, 37] => {
                    let mut ids = Der(Der(value).want(SEQ)?);
                    let mut all = Vec::new();
                    while !ids.0.is_empty() {
                        all.push(ids.want(OID)?);
                    }
                    c.purposes = Some(all);
                }
                [0x55, 0x1d, 17 | 19] => {}
                _ => c.strange |= critical,
            }
        }
    }
    Some(c)
}

impl Cert<'_> {
    fn in_time(&self, now: i64) -> Result<(), i64> {
        if now < self.from {
            return Err(NOT_YET_VALID);
        }
        if now > self.until {
            return Err(EXPIRED);
        }
        Ok(())
    }

    /// The bits of the public key, without the name of its algorithm.
    fn key_bits(&self) -> Option<&[u8]> {
        key_bits(self.key)
    }
}

fn key_bits(spki: &[u8]) -> Option<&[u8]> {
    let mut k = Der(Der(spki).want(SEQ)?);
    k.want(SEQ)?;
    k.want(BITS)
}

/// The text of one value of a name, as UTF-8.
fn name_value(tag: u8, value: &[u8]) -> String {
    let wide = |size: usize| {
        value.chunks(size).map(|c| char::from_u32(c.iter().fold(0, |n, b| n << 8 | *b as u32)).unwrap_or('?')).collect()
    };
    match tag {
        0x0c => String::from_utf8_lossy(value).into_owned(),
        0x1e => wide(2),
        0x1c => wide(4),
        _ => value.iter().map(|b| *b as char).collect(),
    }
}

fn dotted(id: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut n = 0u64;
    for b in id {
        n = (n & (u64::MAX >> 8)) << 7 | (*b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let first = (n / 40).min(2);
                parts.push(first);
                n -= first * 40;
            }
            parts.push(n);
            n = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

/// The short names OpenSSL prints.
fn short_name(id: &[u8]) -> String {
    let known = match id {
        [0x55, 4, x] => match x {
            3 => "CN",
            4 => "SN",
            5 => "serialNumber",
            6 => "C",
            7 => "L",
            8 => "ST",
            9 => "street",
            10 => "O",
            11 => "OU",
            12 => "title",
            13 => "description",
            15 => "businessCategory",
            17 => "postalCode",
            41 => "name",
            42 => "GN",
            43 => "initials",
            44 => "generationQualifier",
            45 => "x500UniqueIdentifier",
            46 => "dnQualifier",
            65 => "pseudonym",
            97 => "organizationIdentifier",
            _ => "",
        },
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "emailAddress",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 2] => "unstructuredName",
        [9, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 1, 1] => "UID",
        [9, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 1, 25] => "DC",
        [0x2b, 6, 1, 4, 1, 0x82, 0x37, 60, 2, 1, 1] => "jurisdictionL",
        [0x2b, 6, 1, 4, 1, 0x82, 0x37, 60, 2, 1, 2] => "jurisdictionST",
        [0x2b, 6, 1, 4, 1, 0x82, 0x37, 60, 2, 1, 3] => "jurisdictionC",
        _ => "",
    };
    if known.is_empty() { dotted(id) } else { known.to_string() }
}

/// What OpenVPN compares: the whole subject as OpenSSL prints it, and the last
/// common name. Characters that do not print are underscores.
fn names_of(subject: &[u8]) -> Option<(String, Option<String>)> {
    let printable = |s: &str| s.chars().map(|c| if c < ' ' || c == '\x7f' { '_' } else { c }).collect::<String>();
    let mut whole = String::new();
    let mut common = None;
    let mut sets = Der(Der(subject).want(SEQ)?);
    while !sets.0.is_empty() {
        let mut set = Der(sets.want(SET)?);
        let mut between = ", ";
        while !set.0.is_empty() {
            let mut pair = Der(set.want(SEQ)?);
            let id = pair.want(OID)?;
            let (tag, value, _) = pair.next()?;
            let text = name_value(tag, value);
            if !whole.is_empty() {
                whole.push_str(between);
            }
            between = " + ";
            whole.push_str(&short_name(id));
            whole.push('=');
            for c in text.chars() {
                match c {
                    '\\' => whole.push_str("\\\\"),
                    c if c < ' ' || c == '\x7f' => whole.push_str(&format!("\\{:02X}", c as u32)),
                    c => whole.push(c),
                }
            }
            if id == [0x55, 4, 3] {
                common = Some(printable(&text));
            }
        }
    }
    Some((whole, common))
}

/// The certificates a list withdraws: who issued them, and their numbers.
struct Withdrawn {
    issuer: Vec<u8>,
    serials: std::collections::HashSet<Vec<u8>>,
}

fn read_list(der: &[u8]) -> Option<Withdrawn> {
    let mut t = Der(Der(Der(der).want(SEQ)?).want(SEQ)?);
    t.maybe(INT);
    t.want(SEQ)?;
    let (SEQ, _, issuer) = t.next()? else { return None };
    time_of(t.next()?)?;
    if matches!(t.0.first(), Some(0x17 | 0x18)) {
        t.next()?;
    }
    let mut serials = std::collections::HashSet::new();
    let mut list = Der(t.maybe(SEQ).unwrap_or(&[]));
    while !list.0.is_empty() {
        serials.insert(plain(Der(list.want(SEQ)?).want(INT)?).to_vec());
    }
    Some(Withdrawn { issuer: issuer.to_vec(), serials })
}

const NAME_KIND: i64 = 3; // 1 whole subject, 2 common name, 3 its beginning
const REMOTE_CERT_TLS: i64 = 4;
const NS_CERT_TYPE: i64 = 8;
const ONLY_13: i64 = 16;
const ONLY_12: i64 = 32;
const FOR_SERVERS: i64 = 64;

/// OpenVPN's rules for the server's certificate: it comes from one of the given
/// certificate authorities or is one of them, it may be used by a server, and
/// what the file asks for with remote-cert-tls and verify-x509-name. The host
/// name plays no part.
#[derive(Debug)]
struct Verifier {
    anchors: Vec<TrustAnchor<'static>>,
    cas: Vec<CertificateDer<'static>>,
    lists: Vec<Withdrawn>,
    name: String,
    flags: i64,
    algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for Withdrawn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} withdrawn", self.serials.len())
    }
}

fn chain_reason(e: &webpki::Error) -> i64 {
    use webpki::Error as E;
    match e {
        E::CertExpired { .. } => EXPIRED,
        E::CertNotValidYet { .. } => NOT_YET_VALID,
        E::UnknownIssuer | E::InvalidSignatureForPublicKey => NOT_FROM_CA,
        E::RequiredEkuNotFoundContext(_) | E::EmptyEkuExtension => NOT_A_SERVER,
        E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | E::SignatureAlgorithmMismatch => CERT_TOO_OLD_KIND,
        _ => CERT_BAD,
    }
}

impl Verifier {
    fn check(&self, cert: &CertificateDer<'_>, others: &[CertificateDer<'_>], now: UnixTime) -> Result<(), i64> {
        let c = read_cert(cert).ok_or(CERT_BAD)?;
        let seconds = now.as_secs() as i64;
        c.in_time(seconds)?;
        if !self.cas.iter().any(|ca| ca.as_ref() == cert.as_ref()) {
            use webpki::Error as E;
            let usage = webpki::KeyUsage::server_auth();
            let chain = webpki::EndEntityCert::try_from(cert).and_then(|ee| {
                ee.verify_for_usage(self.algs.all, &self.anchors, others, now, usage, None, None).map(|_| ())
            });
            match chain {
                Ok(()) => {}
                // Version 1, or marked as a certificate authority: webpki does
                // not take these for a server, OpenSSL does. Straight from one
                // of the given authorities only.
                Err(E::UnsupportedCertVersion | E::CaUsedAsEndEntity) if !c.strange => self.straight(&c, seconds)?,
                Err(e) => return Err(chain_reason(&e)),
            }
        }
        for list in &self.lists {
            for der in std::iter::once(cert).chain(others) {
                let c = read_cert(der).ok_or(CERT_BAD)?;
                if list.issuer == c.issuer && list.serials.contains(c.serial) {
                    return Err(WITHDRAWN);
                }
            }
        }
        self.usable(&c)?;
        self.named(&c)
    }

    fn straight(&self, c: &Cert<'_>, now: i64) -> Result<(), i64> {
        let mut why = NOT_FROM_CA;
        for ca in &self.cas {
            let Some(ca) = read_cert(ca) else { continue };
            if ca.subject != c.issuer {
                continue;
            }
            let spki = SubjectPublicKeyInfoDer::from(ca.key);
            let Ok(key) = webpki::RawPublicKeyEntity::try_from(&spki) else { continue };
            let methods = self.algs.all.iter().filter(|a| a.signature_alg_id().as_ref() == c.method);
            let mut known = false;
            for a in methods {
                known = true;
                if key.verify_signature(*a, c.signed, c.signature).is_ok() {
                    return ca.in_time(now);
                }
            }
            if !known {
                why = CERT_TOO_OLD_KIND;
            }
        }
        Err(why)
    }

    /// May a server use this certificate?
    fn usable(&self, c: &Cert<'_>) -> Result<(), i64> {
        let server = c.purposes.as_ref().map(|all| all.contains(&SERVER_AUTH));
        // what OpenSSL checks for every client: signing, or taking part in a key exchange
        let mut good = server != Some(false)
            && c.netscape.is_none_or(|n| n & 0x40 != 0)
            && c.usage.is_none_or(|u| u & (0x80 | 0x20 | 0x08) != 0);
        if self.flags & REMOTE_CERT_TLS != 0 {
            good &= c.usage.is_some() && server == Some(true);
        }
        if self.flags & FOR_SERVERS != 0 {
            good &= server == Some(true);
        }
        if self.flags & NS_CERT_TYPE != 0 {
            good &= c.netscape.is_some() || server == Some(true);
        }
        // remote-cert-ku: one of up to two sets of bits, all of its bits
        let sets = [(self.flags >> 16) as u8, (self.flags >> 24) as u8];
        if sets != [0, 0] {
            good &= c.usage.is_some_and(|u| sets.iter().any(|s| *s != 0 && u & s == *s));
        }
        if good { Ok(()) } else { Err(NOT_A_SERVER) }
    }

    fn named(&self, c: &Cert<'_>) -> Result<(), i64> {
        let kind = self.flags & NAME_KIND;
        if kind == 0 {
            return Ok(());
        }
        let (whole, common) = names_of(c.subject).ok_or(CERT_BAD)?;
        let good = match (kind, common) {
            (1, _) => whole == self.name,
            (2, Some(n)) => n == self.name,
            (3, Some(n)) => n.starts_with(&self.name),
            _ => false,
        };
        if good { Ok(()) } else { Err(WRONG_NAME) }
    }

    /// The signature of the handshake with the key of a certificate that webpki
    /// does not take (version 1).
    fn raw_signature(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct, tls13: bool) -> Result<HandshakeSignatureValid, rustls::Error> {
        let c = read_cert(cert).ok_or_else(|| refused(CERT_BAD))?;
        let spki = SubjectPublicKeyInfoDer::from(c.key);
        if tls13 {
            return rustls::crypto::verify_tls13_signature_with_raw_key(msg, &spki, dss, &self.algs);
        }
        let key = webpki::RawPublicKeyEntity::try_from(&spki).map_err(|_| refused(CERT_BAD))?;
        let known = self.algs.mapping.iter().find(|m| m.0 == dss.scheme).map_or(&[][..], |m| m.1);
        if known.iter().any(|a| key.verify_signature(*a, msg, dss.signature()).is_ok()) {
            return Ok(HandshakeSignatureValid::assertion());
        }
        Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature))
    }
}

fn version_3(cert: &CertificateDer<'_>) -> bool {
    read_cert(cert).is_some_and(|c| c.version == 3)
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates, now).map(|_| ServerCertVerified::assertion()).map_err(refused)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if version_3(cert) {
            return rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs);
        }
        self.raw_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if version_3(cert) {
            return rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs);
        }
        self.raw_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// --- the TLS client ----------------------------------------------------------

/// Every section of a PEM text; None when one is broken.
fn sections(text: &[u8]) -> Option<Vec<(SectionKind, Vec<u8>)>> {
    <(SectionKind, Vec<u8>)>::pem_slice_iter(text).collect::<Result<_, _>>().ok()
}

fn certificates(text: &[u8]) -> Vec<CertificateDer<'static>> {
    let all = sections(text).unwrap_or_default();
    all.into_iter().filter(|s| s.0 == SectionKind::Certificate).map(|s| CertificateDer::from(s.1)).collect()
}

fn our_key(cert: &CertificateDer<'_>, text: &[u8]) -> Result<Arc<dyn rustls::sign::SigningKey>, i64> {
    let bad = if text.windows(9).any(|w| w == b"ENCRYPTED") { KEY_LOCKED } else { KEY_UNUSABLE };
    for (kind, mut der) in sections(text).ok_or(bad)? {
        let key = match kind {
            SectionKind::PrivateKey => PrivateKeyDer::Pkcs8(der.as_slice().into()),
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(der.as_slice().into()),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(der.as_slice().into()),
            _ => continue,
        };
        let made = provider::sign::any_supported_type(&key);
        wipe(&mut der);
        let made = made.map_err(|_| bad)?;
        let ours = read_cert(cert).ok_or(CERT_UNREADABLE)?;
        let public = made.public_key().ok_or(bad)?;
        if ours.key_bits().is_none() || ours.key_bits() != key_bits(public.as_ref()) {
            return Err(KEY_OTHER);
        }
        return Ok(made);
    }
    Err(bad)
}

struct Texts<'a> {
    ca: &'a [u8],
    cert: &'a [u8],
    key: &'a [u8],
    list: &'a [u8],
    name: &'a [u8],
}

fn configure(t: Texts<'_>, flags: i64) -> Result<rustls::ClientConfig, i64> {
    let mut cas = certificates(t.ca);
    let own = |c: &CertificateDer<'static>| webpki::anchor_from_trusted_cert(c).ok().map(|a| a.to_owned());
    cas.retain(|c| own(c).is_some() && read_cert(c).is_some());
    let anchors: Vec<_> = cas.iter().filter_map(own).collect();
    if anchors.is_empty() {
        return Err(CA_UNREADABLE);
    }
    let mut lists = Vec::new();
    if !t.list.is_empty() {
        for (kind, der) in sections(t.list).ok_or(LIST_UNREADABLE)? {
            if kind == SectionKind::Crl {
                lists.push(read_list(&der).ok_or(LIST_UNREADABLE)?);
            }
        }
        if lists.is_empty() {
            return Err(LIST_UNREADABLE);
        }
    }
    let made = provider::default_provider();
    let name = String::from_utf8_lossy(t.name).into_owned();
    let algs = made.signature_verification_algorithms;
    let rules = Verifier { anchors, cas, lists, name, flags, algs };
    let versions: &[&rustls::SupportedProtocolVersion] = match flags & (ONLY_12 | ONLY_13) {
        ONLY_12 => &[&rustls::version::TLS12],
        ONLY_13 => &[&rustls::version::TLS13],
        _ => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let made = rustls::ClientConfig::builder_with_provider(Arc::new(made))
        .with_protocol_versions(versions)
        .map_err(|_| NOTHING_IN_COMMON)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(rules));
    let mut conf = if t.cert.is_empty() && t.key.is_empty() {
        made.with_no_client_auth()
    } else {
        let chain = certificates(t.cert);
        let first = chain.first().ok_or(CERT_UNREADABLE)?;
        let key = our_key(first, t.key)?;
        // CertifiedKey::new does not look into the certificate: version 1 is fine
        let pair = rustls::sign::CertifiedKey::new(chain, key);
        made.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(pair)))
    };
    conf.enable_sni = false;
    conf.resumption = rustls::client::Resumption::disabled();
    Ok(conf)
}

struct Tls {
    conn: rustls::ClientConnection,
    failed: i64,
    left: bool,
    text: String,
}

fn reason(e: &rustls::Error) -> i64 {
    use rustls::AlertDescription as A;
    use rustls::Error as E;
    match e {
        E::InvalidCertificate(CertificateError::Other(OtherError(o))) => o.downcast_ref::<Refused>().map_or(CERT_BAD, |r| r.0),
        E::InvalidCertificate(_) | E::NoCertificatesPresented => CERT_BAD,
        E::AlertReceived(
            A::BadCertificate
            | A::UnsupportedCertificate
            | A::CertificateRevoked
            | A::CertificateExpired
            | A::CertificateUnknown
            | A::CertificateRequired
            | A::NoCertificate
            | A::UnknownCA
            | A::AccessDenied,
        ) => WE_ARE_REFUSED,
        E::AlertReceived(A::HandshakeFailure | A::ProtocolVersion | A::InsufficientSecurity) => NOTHING_IN_COMMON,
        E::AlertReceived(A::CloseNotify | A::UserCanceled) => SERVER_LEFT,
        E::PeerIncompatible(_) => NOTHING_IN_COMMON,
        _ => BROKEN,
    }
}

impl Tls {
    fn fail(&mut self, why: i64, text: String) {
        if self.failed == 0 {
            self.failed = why;
            self.text = text.chars().filter(|c| (' '..='~').contains(c)).take(160).collect();
        }
    }

    fn waiting(&mut self) -> bool {
        self.conn.reader().fill_buf().is_ok_and(|b| !b.is_empty())
    }

    fn feed(&mut self, mut data: &[u8]) -> i64 {
        let all = data.len();
        while self.failed == 0 && !data.is_empty() {
            match self.conn.read_tls(&mut data) {
                Ok(0) => break,
                Ok(_) => {}
                // 16 KB of plaintext wait to be read; anything else is too much
                Err(_) if self.waiting() => break,
                Err(e) => self.fail(BROKEN, e.to_string()),
            }
            match self.conn.process_new_packets() {
                Ok(s) => self.left |= s.peer_has_closed(),
                Err(e) => self.fail(reason(&e), e.to_string()),
            }
        }
        if self.failed == 0 { (all - data.len()) as i64 } else { -1 }
    }

    fn state(&mut self) -> i64 {
        if self.failed == 0 && self.left && !self.waiting() {
            self.fail(SERVER_LEFT, "the server ended TLS".into());
        }
        match self.failed {
            0 => !self.conn.is_handshaking() as i64,
            why => -why,
        }
    }
}

/// The rules for TLS sessions, from PEM texts: the certificate authorities, our
/// certificate (with those between it and its authority after it) and its key,
/// a list of withdrawn certificates, and the name to look for. A length of 0:
/// not given. flags: 0 to 3 the kind of name (0 none, 1 whole subject, 2 common
/// name, 3 its beginning), 4 remote-cert-tls server, 8 ns-cert-type server,
/// 16 only TLS 1.3, 32 only TLS 1.2, 64 must say it is for servers, bits 16-23
/// and 24-31 key usages of which one must be there. A handle; -reason; 0 no room.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kryos_tlsmem_conf(
    ca: i64, ca_n: i64, cert: i64, cert_n: i64, key: i64, key_n: i64, list: i64, list_n: i64, name: i64, name_n: i64, flags: i64,
) -> i64 {
    guard(-BROKEN, || {
        let Some(ca) = bytes(ca, ca_n) else { return -CA_UNREADABLE };
        let (Some(cert), Some(key)) = (bytes(cert, cert_n), bytes(key, key_n)) else { return -CERT_UNREADABLE };
        let (Some(list), Some(name)) = (bytes(list, list_n), bytes(name, name_n)) else { return -LIST_UNREADABLE };
        match configure(Texts { ca, cert, key, list, name }, flags) {
            Ok(c) => put(Thing::Conf(Arc::new(c))),
            Err(why) => -why,
        }
    })
}

/// A new session under the rules of conf. A handle, or 0.
#[no_mangle]
pub extern "C" fn kryos_tlsmem_open(conf: i64) -> i64 {
    guard(0, || {
        let made = with(conf, |t| {
            let Thing::Conf(c) = t else { return None };
            Some(c.clone())
        });
        let Some(conf) = made else { return 0 };
        // the name is not sent and not checked, rustls only wants to have one
        let Ok(name) = ServerName::try_from("server") else { return 0 };
        match rustls::ClientConnection::new(conf, name) {
            Ok(conn) => put(Thing::Tls(Arc::new(Mutex::new(Tls { conn, failed: 0, left: false, text: String::new() })))),
            Err(_) => 0,
        }
    })
}

/// Ends a session or its rules. 1 done, 0 no such handle.
#[no_mangle]
pub extern "C" fn kryos_tlsmem_free(h: i64) -> i64 {
    kryos_key_free(h)
}

fn session(h: i64, bad: i64, body: impl FnOnce(&mut Tls) -> i64) -> i64 {
    guard(bad, || {
        let Some(t) = with(h, |t| {
            let Thing::Tls(t) = t else { return None };
            Some(t.clone())
        }) else {
            return bad;
        };
        let mut t = t.lock().unwrap_or_else(|e| e.into_inner());
        body(&mut t)
    })
}

/// Hands in bytes from the server. The number taken; less than n when plaintext
/// must be read first; -1 when TLS has failed (see kryos_tlsmem_state).
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_feed(h: i64, p: i64, n: i64) -> i64 {
    let Some(data) = bytes(p, n) else { return -1 };
    session(h, -1, |t| t.feed(data))
}

/// Takes bytes for the server. The number of them, 0 none. After a failure this
/// still gives the alert that tells the server.
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_take(h: i64, out: i64, room: i64) -> i64 {
    let Some(out) = bytes_mut(out, room) else { return 0 };
    session(h, 0, |t| {
        let mut left = &mut out[..];
        while !left.is_empty() && t.conn.wants_write() {
            if !t.conn.write_tls(&mut left).is_ok_and(|n| n > 0) {
                break;
            }
        }
        room - left.len() as i64
    })
}

/// Reads plaintext of one record, as much as there is room for. 0: none yet.
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_read(h: i64, out: i64, room: i64) -> i64 {
    let Some(out) = bytes_mut(out, room) else { return 0 };
    session(h, 0, |t| {
        let mut r = t.conn.reader();
        let n = match r.fill_buf() {
            Ok(b) => {
                let n = b.len().min(out.len());
                out[..n].copy_from_slice(&b[..n]);
                n
            }
            Err(_) => 0,
        };
        r.consume(n);
        n as i64
    })
}

/// Writes plaintext. n, or -1 when the session is not ready or takes no more.
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_write(h: i64, p: i64, n: i64) -> i64 {
    let Some(data) = bytes(p, n) else { return -1 };
    session(h, -1, |t| {
        if t.failed != 0 || t.conn.is_handshaking() || t.conn.writer().write_all(data).is_err() {
            return -1;
        }
        n
    })
}

/// 0 the handshake is going on, 1 ready, -reason TLS has ended.
#[no_mangle]
pub extern "C" fn kryos_tlsmem_state(h: i64) -> i64 {
    session(h, -BROKEN, |t| t.state())
}

/// Keying material of a ready session (RFC 5705) without a context. 1 or 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_export(h: i64, label: i64, label_n: i64, out: i64, n: i64) -> i64 {
    let (Some(label), Some(out)) = (bytes(label, label_n), bytes_mut(out, n)) else { return 0 };
    session(h, 0, |t| t.conn.export_keying_material(out, label, None).is_ok() as i64)
}

/// 12 or 13 for TLS 1.2 or 1.3, 0 not known yet.
#[no_mangle]
pub extern "C" fn kryos_tlsmem_version(h: i64) -> i64 {
    session(h, 0, |t| match t.conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_2) => 12,
        Some(rustls::ProtocolVersion::TLSv1_3) => 13,
        _ => 0,
    })
}

/// Why TLS ended, for a developer: printable ASCII, no secrets. Its length.
#[no_mangle]
pub unsafe extern "C" fn kryos_tlsmem_error(h: i64, out: i64, room: i64) -> i64 {
    let Some(out) = bytes_mut(out, room) else { return 0 };
    session(h, 0, |t| {
        let n = t.text.len().min(out.len());
        out[..n].copy_from_slice(&t.text.as_bytes()[..n]);
        n as i64
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    }

    fn p(b: &[u8]) -> i64 {
        b.as_ptr() as i64
    }

    fn pm(b: &mut [u8]) -> i64 {
        b.as_mut_ptr() as i64
    }

    fn n(b: &[u8]) -> i64 {
        b.len() as i64
    }

    // --- hashes and derivations ---

    fn md5(data: &[u8]) -> Vec<u8> {
        let mut h = Md5::new();
        h.update(data);
        h.finish().to_vec()
    }

    #[test]
    fn md5_rfc1321() {
        for (i, k) in MD5_K.iter().enumerate() {
            assert_eq!(*k, ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32, "constant {i}");
        }
        for (text, want) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
            ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(md5(text.as_bytes()), hex(want), "{text}");
        }
        // fed in pieces of every size it is the same
        let data: Vec<u8> = (0..500u32).map(|i| (i * 7) as u8).collect();
        let whole = md5(&data);
        for size in 1..130 {
            let mut h = Md5::new();
            data.chunks(size).for_each(|c| h.update(c));
            assert_eq!(h.finish().to_vec(), whole, "{size}");
        }
    }

    #[test]
    fn hmac_md5_rfc2202() {
        let long = [0xaau8; 80];
        for (key, data, want) in [
            (vec![0x0b; 16], b"Hi There".to_vec(), "9294727a3638bb1c13f48ef8158bfc9d"),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(), "750c783e6ab0b503eaa86e310a5db738"),
            (vec![0xaa; 16], vec![0xdd; 50], "56be34521d144c88dbb8c733f0e8b3f6"),
            (long.to_vec(), b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(), "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"),
            (
                long.to_vec(),
                b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
                "6f630fad67cda0ee1fb1f562db3aa53e",
            ),
        ] {
            assert_eq!(MacMd5::new(&key).sign(&[&data]).to_vec(), hex(want));
        }
    }

    fn mac_of(kind: i64, key: &[u8], parts: [&[u8]; 3]) -> Vec<u8> {
        let [a, b, c] = parts;
        let mut out = [0u8; 64];
        unsafe {
            let h = kryos_mac_key(kind, p(key), n(key));
            assert!(h > 0);
            let len = kryos_mac_sign(h, p(a), n(a), p(b), n(b), p(c), n(c), pm(&mut out)) as usize;
            let mut tag = out[..len].to_vec();
            let check = |t: &[u8]| kryos_mac_check(h, p(a), n(a), p(b), n(b), p(c), n(c), p(t), n(t));
            assert_eq!(check(&tag), 1);
            assert_eq!(check(&tag[..len - 1]), 0);
            assert_eq!(check(&[]), 0);
            for i in 0..len {
                tag[i] ^= 1;
                assert_eq!(check(&tag), 0, "byte {i}");
                tag[i] ^= 1;
            }
            assert_eq!(kryos_key_free(h), 1);
            assert_eq!(check(&tag), 0);
            tag
        }
    }

    #[test]
    fn hmac_sha_rfc2202_rfc4231() {
        let what = b"what do ya want for nothing?";
        for (kind, key, data, want) in [
            (1, &[0x0b; 20][..], &b"Hi There"[..], "b617318655057264e28bc0b6fb378c8ef146be00"),
            (1, b"Jefe", what, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
            (2, &[0x0b; 20], b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (2, b"Jefe", what, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (
                3,
                b"Jefe",
                what,
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            ),
            (
                4,
                b"Jefe",
                what,
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        ] {
            let want = hex(want);
            assert_eq!(mac_of(kind, key, [data, b"", b""]), want);
            assert_eq!(mac_of(kind, key, [&data[..3], &data[3..5], &data[5..]]), want, "in three parts");
        }
    }

    #[test]
    fn prf_of_tls1() {
        // made with OpenSSL 3.5: openssl kdf -kdfopt digest:MD5-SHA1 ... TLS1-PRF
        let run = |secret: &[u8], seed: &[u8], len: usize| {
            let mut out = vec![0x55; len];
            assert_eq!(unsafe { kryos_prf_tls1(p(secret), n(secret), p(seed), n(seed), pm(&mut out), n(&out)) }, 1);
            out
        };
        for (secret, seed, want) in PRF {
            let want = hex(want);
            assert_eq!(run(&hex(secret), &hex(seed), want.len()), want, "{secret}");
            // a shorter answer is the beginning of a longer one
            for len in [1, 16, 17, 20, 21] {
                assert_eq!(run(&hex(secret), &hex(seed), len), want[..len]);
            }
        }
    }

    // secret (even and odd length), label and seed, answer
    const PRF: [(&str, &str, &str); 3] = [
        (
            "abababababababababababababababababababababababababababababababababababababababababababababababab",
            "5052462054657374766563746f72cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "d3d4d1e349b5d515044666d51de32bab258cb521b6b053463e354832fd976754443bcf9a296519bc289abcbc1187e4ebd31e602353776c408aafb74cbc85eff69255f9788faa184cbb957a9819d84a5d7eb006eb459d3ae8de9810454b8b2d8f1afbc655a8c9a013",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            "4f70656e56504e206d6173746572207365637265746465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3",
            "09f405c10d0aff3deb0def93a22f90019dad92257fa8b3cff08feac52940148f44ad782dfdfe29aee9edda3b858a8526",
        ),
        (
            "050a0f14191e23282d32373c41464b50555a5f64696e73787d82878c91969ba0a5aaafb4b9bec3c8cdd2d7dce1e6eb",
            "4f70656e56504e206b657920657870616e73696f6efffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1c0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0",
            "af511b12ea577a70e9d35478e592e519b14497e74494ab48794b316fcf7fca45ac7c15c65931cf31fc91bd29c9bb349c442d4b9cb12f321f29bb686857f3abd5ceac8e3bda06c0d27da576d3fc35f7e65a0378b6b890572dc2bab87bd658157091ea7781c6ed1a8acf41b9ee976368ebab0364382300e09c10985e962fa99a5de27c329ce54cdaff4520e69c6eda14819324954c8a1f3947be2eff5fb4d9bd844a652f3927ba048bc52211ffdc6a9863a60c5f74e76b0ff71ca470a9a9a07f3a9564ec972f33dbaa248b95cd8c1cacb10a499ff252f87f376800038381d2102c845d6f33259ce985c56b5ff9e9fbb213d39ee50f0b95248c1c235a9f1f941d4d",
        ),
    ];

    // --- ciphers ---

    /// key, nonce, additional data, plaintext, ciphertext, tag
    fn aead_vector(kind: i64, v: [&str; 6]) {
        let [key, nonce, ad, plain, cipher, tag] = v.map(hex);
        let mut buf = plain.clone();
        let mut got = [0u8; 16];
        unsafe {
            let h = kryos_aead_key(kind, p(&key), n(&key));
            assert!(h > 0);
            assert_eq!(kryos_aead_seal(h, p(&nonce), p(&ad), n(&ad), pm(&mut buf), n(&buf), pm(&mut got)), 1);
            assert_eq!((&buf, &got[..]), (&cipher, &tag[..]));
            for i in 0..16 {
                let mut bad = got;
                bad[i] ^= 0x80;
                let mut b = buf.clone();
                assert_eq!(kryos_aead_open(h, p(&nonce), p(&ad), n(&ad), pm(&mut b), n(&b), p(&bad)), 0);
                assert!(b.iter().all(|x| *x == 0), "nothing unproven is left");
            }
            assert_eq!(kryos_aead_open(h, p(&nonce), p(&ad), n(&ad), pm(&mut buf), n(&buf), p(&got)), 1);
            assert_eq!(buf, plain);
            assert_eq!(kryos_key_free(h), 1);
            assert_eq!(kryos_aead_seal(h, p(&nonce), p(&ad), n(&ad), pm(&mut buf), n(&buf), pm(&mut got)), 0);
        }
    }

    #[test]
    fn aes_gcm_nist() {
        // test cases 4, 10 and 16 of the GCM specification
        let plain = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
        let ad = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
        let nonce = "cafebabefacedbaddecaf888";
        aead_vector(1, [
            "feffe9928665731c6d6a8f9467308308",
            nonce,
            ad,
            plain,
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        ]);
        aead_vector(1, [
            "feffe9928665731c6d6a8f9467308308feffe9928665731c",
            nonce,
            ad,
            plain,
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
            "2519498e80f1478f37ba55bd6d27618c",
        ]);
        aead_vector(1, [
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            nonce,
            ad,
            plain,
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ]);
    }

    #[test]
    fn chacha20_poly1305_rfc8439() {
        aead_vector(2, [
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            "070000004041424344454647",
            "50515253c0c1c2c3c4c5c6c7",
            "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
            "1ae10b594f09e26a7e902ecbd0600691",
        ]);
    }

    const BLOCKS: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

    #[test]
    fn aes_cbc_sp800_38a() {
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        for (key, want) in [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
            ),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
            ),
        ] {
            let key = hex(key);
            unsafe {
                let seal = kryos_cbc_key(p(&key), n(&key), 0);
                let open = kryos_cbc_key(p(&key), n(&key), 1);
                assert!(seal > 0 && open > 0 && seal != open);
                let mut buf = hex(BLOCKS);
                buf.resize(80, 0);
                assert_eq!(kryos_cbc_seal(seal, p(&iv), pm(&mut buf), 64, 80), 80);
                assert_eq!(buf[..64], hex(want)[..]);
                assert_eq!(kryos_cbc_open(open, p(&iv), pm(&mut buf), 80), 64);
                assert_eq!(buf[..64], hex(BLOCKS)[..]);
                assert!(buf[64..].iter().all(|b| *b == 16));
                // every length there and back; the room is respected
                for len in 0..200i64 {
                    let mut buf = vec![7u8; 240];
                    let all = kryos_cbc_seal(seal, p(&iv), pm(&mut buf), len, 240);
                    assert_eq!(all, (len / 16 + 1) * 16);
                    assert!(buf[all as usize..].iter().all(|b| *b == 7));
                    assert_eq!(kryos_cbc_open(open, p(&iv), pm(&mut buf), all), len);
                    assert!(buf[..len as usize].iter().all(|b| *b == 7));
                    assert_eq!(kryos_cbc_seal(seal, p(&iv), pm(&mut buf), len, all - 1), -1);
                }
                // the directions are not mixed up, odd lengths are refused
                let mut buf = vec![7u8; 48];
                assert_eq!(kryos_cbc_seal(open, p(&iv), pm(&mut buf), 5, 48), -1);
                assert_eq!(kryos_cbc_open(seal, p(&iv), pm(&mut buf), 48), -1);
                for len in [-16, 0, 1, 15, 17, i64::MAX & -16] {
                    assert_eq!(kryos_cbc_open(open, p(&iv), pm(&mut buf), len), -1);
                }
                for len in [-1, i64::MAX, i64::MIN] {
                    assert_eq!(kryos_cbc_seal(seal, p(&iv), pm(&mut buf), len, i64::MAX), -1);
                }
                kryos_key_free(seal);
                kryos_key_free(open);
            }
        }
    }

    #[test]
    fn aes_cbc_wrong_padding() {
        // plaintexts with a wrong end, made with counter-free means: seal a
        // block that already holds the padding under test, then drop ours
        let key = [9u8; 16];
        let iv = [3u8; 16];
        unsafe {
            let seal = kryos_cbc_key(p(&key), 16, 0);
            let open = kryos_cbc_key(p(&key), 16, 1);
            for (end, want) in [
                (vec![1u8], 15),
                (vec![2, 2], 14),
                (vec![16; 16], 0),
                (vec![0], -1),
                (vec![17], -1),
                (vec![1, 2], -1),
                (vec![3, 2, 3], -1),
                (vec![255], -1),
            ] {
                let mut buf = vec![0xeeu8; 32];
                buf[16 - end.len()..16].copy_from_slice(&end);
                assert_eq!(kryos_cbc_seal(seal, p(&iv), pm(&mut buf), 16, 32), 32);
                assert_eq!(kryos_cbc_open(open, p(&iv), pm(&mut buf), 16), want, "{end:?}");
            }
        }
    }

    #[test]
    fn aes_ctr_sp800_38a() {
        let iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        for (key, want) in [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
            ),
        ] {
            let key = hex(key);
            unsafe {
                let h = kryos_ctr_key(p(&key), n(&key));
                for len in [64usize, 1, 15, 16, 17, 33, 63, 0] {
                    let mut buf = hex(BLOCKS);
                    assert_eq!(kryos_ctr_xor(h, p(&iv), pm(&mut buf), len as i64), 1);
                    assert_eq!(buf[..len], hex(want)[..len]);
                    assert_eq!(buf[len..], hex(BLOCKS)[len..]);
                }
                // all 128 bits of the counter carry
                let (mut last, mut zero) = ([0u8; 32], [0u8; 16]);
                assert_eq!(kryos_ctr_xor(h, p(&[0xff; 16]), pm(&mut last), 32), 1);
                assert_eq!(kryos_ctr_xor(h, p(&[0; 16]), pm(&mut zero), 16), 1);
                assert_eq!(last[16..], zero);
                kryos_key_free(h);
            }
        }
    }

    #[test]
    fn handles_and_bad_arguments() {
        let key = [1u8; 32];
        let mut buf = [0u8; 64];
        unsafe {
            let h = kryos_aead_key(1, p(&key), 32);
            assert_eq!(kryos_key_free(h), 1);
            assert_eq!(kryos_key_free(h), 0, "twice");
            // the place is used again, the old handle stays dead
            let again: Vec<i64> = (0..50).map(|_| kryos_aead_key(2, p(&key), 32)).collect();
            assert!(!again.contains(&h) && again.iter().all(|x| *x > 0));
            assert_eq!(kryos_aead_seal(h, p(&key), 0, 0, pm(&mut buf), 4, pm(&mut buf)), 0);
            for h in &again {
                // another kind of key
                assert_eq!(kryos_cbc_seal(*h, p(&key), pm(&mut buf), 4, 64), -1);
                assert_eq!(kryos_ctr_xor(*h, p(&key), pm(&mut buf), 4), 0);
                assert_eq!(kryos_mac_sign(*h, 0, 0, 0, 0, 0, 0, pm(&mut buf)), 0);
                assert_eq!(kryos_tlsmem_open(*h), 0);
                assert_eq!(kryos_tlsmem_state(*h), -BROKEN);
            }
            let h = again[0];
            for (ad, ad_n, b, b_n) in [(0, 5, pm(&mut buf), 5), (p(&key), -1, pm(&mut buf), 5), (0, 0, 0, 5), (0, 0, pm(&mut buf), -5), (0, 0, pm(&mut buf), i64::MAX)] {
                assert_eq!(kryos_aead_seal(h, p(&key), ad, ad_n, b, b_n, pm(&mut buf)), 0);
                assert_eq!(kryos_aead_open(h, p(&key), ad, ad_n, b, b_n, p(&key)), 0);
            }
            assert_eq!(kryos_aead_seal(h, 0, 0, 0, pm(&mut buf), 5, pm(&mut buf)), 0);
            assert_eq!(kryos_aead_seal(h, p(&key), 0, 0, pm(&mut buf), 5, 0), 0);
            again.iter().for_each(|h| assert_eq!(kryos_key_free(*h), 1));
            for (kind, len) in [(1, 15), (1, 0), (1, 33), (2, 16), (3, 32), (0, 32), (1, -1), (1, i64::MIN)] {
                assert_eq!(kryos_aead_key(kind, p(&key), len), 0, "{kind} {len}");
            }
            assert_eq!(kryos_aead_key(1, 0, 32), 0);
            assert_eq!(kryos_cbc_key(p(&key), 20, 0) + kryos_cbc_key(p(&key), 20, 1) + kryos_ctr_key(p(&key), 1), 0);
            assert_eq!(kryos_mac_key(0, p(&key), 20) + kryos_mac_key(5, p(&key), 20) + kryos_mac_key(1, 0, 20), 0);
            for h in [0, -1, 1, 7, i64::MAX, i64::MIN, 1 << 60] {
                assert_eq!(kryos_key_free(h) + kryos_tlsmem_open(h) + kryos_tlsmem_free(h), 0);
            }
        }
    }

    #[test]
    fn secrets_are_overwritten() {
        let mut place = std::mem::MaybeUninit::new(Secret::new([0xabu8; 40]));
        unsafe {
            let at = place.as_mut_ptr() as *const u8;
            assert_eq!(std::ptr::read_volatile(at), 0xab);
            std::ptr::drop_in_place(place.as_mut_ptr());
            assert!((0..40).all(|i| std::ptr::read_volatile(at.add(i)) == 0));
        }
        let key = [0xcdu8; 32];
        let mut place = std::mem::MaybeUninit::new(Secret::new(Encrypt::new(&key).unwrap()));
        unsafe {
            let at = place.as_mut_ptr() as *const u8;
            let size = std::mem::size_of::<Secret<Encrypt>>();
            assert!((0..size - 16).any(|i| (0..16).all(|k| std::ptr::read_volatile(at.add(i + k)) == 0xcd)), "the key is there");
            std::ptr::drop_in_place(place.as_mut_ptr());
            assert!((0..size).all(|i| std::ptr::read_volatile(at.add(i)) == 0));
        }
    }

    #[test]
    fn a_panic_stays_inside() {
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let got = guard(-7, || panic!("inside"));
        std::panic::set_hook(quiet);
        assert_eq!(got, -7);
    }

    // --- certificates made here, so that every oddity can be had ---

    fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let mut v = vec![tag];
        match body.len() {
            n @ 0..=127 => v.push(n as u8),
            n @ 128..=255 => v.extend([0x81, n as u8]),
            n => v.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        v.extend(body);
        v
    }

    fn name(fields: &[(&[u8], &str)]) -> Vec<u8> {
        let sets: Vec<u8> = fields
            .iter()
            .flat_map(|(id, text)| tlv(SET, &[&tlv(SEQ, &[&tlv(OID, &[id]), &tlv(12, &[text.as_bytes()])])]))
            .collect();
        tlv(SEQ, &[&sets])
    }

    fn cn(text: &str) -> Vec<u8> {
        name(&[(&[0x55, 4, 3], text)])
    }

    #[derive(Clone)]
    struct Made {
        der: Vec<u8>,
        subject: Vec<u8>,
        pkcs8: Vec<u8>,
    }

    #[derive(Clone)]
    struct Spec {
        version: u8,
        subject: Vec<u8>,
        serial: Vec<u8>,
        from: &'static str,
        until: &'static str,
        extensions: Vec<Vec<u8>>,
        method: &'static [u8],
    }

    const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];

    fn spec(subject: &str) -> Spec {
        Spec {
            version: 3,
            subject: cn(subject),
            serial: vec![0x11],
            from: "200101000000Z",
            until: "491231235959Z",
            extensions: vec![],
            method: ECDSA_SHA256,
        }
    }

    fn when(text: &str) -> Vec<u8> {
        tlv(if text.len() == 13 { 0x17 } else { 0x18 }, &[text.as_bytes()])
    }

    fn make(s: &Spec, by: Option<&Made>) -> Made {
        let rng = ring::rand::SystemRandom::new();
        let kind = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(kind, &rng).unwrap().as_ref().to_vec();
        let ours = EcdsaKeyPair::from_pkcs8(kind, &pkcs8, &rng).unwrap();
        let point = tlv(BITS, &[&[0], ours.public_key().as_ref()]);
        let curve = tlv(SEQ, &[&tlv(OID, &[&hex("2a8648ce3d0201")]), &tlv(OID, &[&hex("2a8648ce3d030107")])]);
        let method = tlv(SEQ, &[&tlv(OID, &[s.method])]);
        let version = if s.version == 1 { vec![] } else { tlv(0xa0, &[&tlv(INT, &[&[s.version - 1]])]) };
        let more = if s.extensions.is_empty() { vec![] } else { tlv(0xa3, &[&tlv(SEQ, &[&s.extensions.concat()])]) };
        let tbs = tlv(
            SEQ,
            &[
                &version,
                &tlv(INT, &[&s.serial]),
                &method,
                by.map_or(&s.subject, |b| &b.subject),
                &tlv(SEQ, &[&when(s.from), &when(s.until)]),
                &s.subject,
                &tlv(SEQ, &[&curve, &point]),
                &more,
            ],
        );
        let signer = EcdsaKeyPair::from_pkcs8(kind, by.map_or(&pkcs8, |b| &b.pkcs8), &rng).unwrap();
        let signature = signer.sign(&rng, &tbs).unwrap();
        let der = tlv(SEQ, &[&tbs, &method, &tlv(BITS, &[&[0], signature.as_ref()])]);
        Made { der, subject: s.subject.clone(), pkcs8 }
    }

    fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let critical = if critical { tlv(1, &[&[0xff]]) } else { vec![] };
        tlv(SEQ, &[&tlv(OID, &[id]), &critical, &tlv(OCTETS, &[value])])
    }

    fn is_ca() -> Vec<u8> {
        extension(&[0x55, 0x1d, 19], true, &tlv(SEQ, &[&tlv(1, &[&[0xff]])]))
    }

    fn key_usage(bits: u8) -> Vec<u8> {
        extension(&[0x55, 0x1d, 15], true, &tlv(BITS, &[&[0, bits]]))
    }

    fn netscape(bits: u8) -> Vec<u8> {
        extension(&hex("6086480186f8420101"), false, &tlv(BITS, &[&[0, bits]]))
    }

    fn purpose(last: u8) -> Vec<u8> {
        extension(&[0x55, 0x1d, 37], false, &tlv(SEQ, &[&tlv(OID, &[&[0x2b, 6, 1, 5, 5, 7, 3, last]])]))
    }

    fn authority(name: &str) -> Made {
        let mut s = spec(name);
        s.extensions = vec![is_ca()];
        make(&s, None)
    }

    fn pem(label: &str, der: &[u8]) -> String {
        use ::base64::{engine::general_purpose::STANDARD, Engine};
        let text = STANDARD.encode(der);
        let lines: Vec<&str> = text.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn pems(all: &[&Made]) -> String {
        all.iter().map(|m| pem("CERTIFICATE", &m.der)).collect()
    }

    fn conf(ca: &str, ours: Option<(&str, &str)>, list: &str, name: &str, flags: i64) -> i64 {
        let (cert, key) = ours.unwrap_or(("", ""));
        unsafe {
            kryos_tlsmem_conf(
                p(ca.as_bytes()), n(ca.as_bytes()), p(cert.as_bytes()), n(cert.as_bytes()), p(key.as_bytes()), n(key.as_bytes()),
                p(list.as_bytes()), n(list.as_bytes()), p(name.as_bytes()), n(name.as_bytes()), flags,
            )
        }
    }

    /// A server that takes any client certificate, also of version 1, and
    /// checks that the client holds its key.
    #[derive(Debug)]
    struct AnyClient(WebPkiSupportedAlgorithms, Mutex<Vec<u8>>);

    impl AnyClient {
        fn proven(&self, msg: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            let c = read_cert(cert).unwrap();
            let spki = SubjectPublicKeyInfoDer::from(c.key);
            let key = webpki::RawPublicKeyEntity::try_from(&spki).unwrap();
            let algs = self.0.mapping.iter().find(|m| m.0 == dss.scheme).unwrap().1;
            assert!(algs.iter().any(|a| key.verify_signature(*a, msg, dss.signature()).is_ok()));
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    impl rustls::server::danger::ClientCertVerifier for AnyClient {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn client_auth_mandatory(&self) -> bool {
            false
        }
        fn verify_client_cert(
            &self, cert: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            *self.1.lock().unwrap() = cert.to_vec();
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.proven(m, c, d)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.proven(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    struct Pair {
        client: i64,
        server: rustls::ServerConnection,
        seen: Arc<AnyClient>,
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            kryos_tlsmem_free(self.client);
        }
    }

    fn pair(conf: i64, chain: &[&Made], tls: &'static [&'static rustls::SupportedProtocolVersion]) -> Pair {
        let seen = Arc::new(AnyClient(provider::default_provider().signature_verification_algorithms, Mutex::new(vec![])));
        let key = provider::sign::any_supported_type(&PrivateKeyDer::Pkcs8(chain[0].pkcs8.clone().into())).unwrap();
        let chain = chain.iter().map(|m| CertificateDer::from(m.der.clone())).collect();
        let resolver = rustls::sign::SingleCertAndKey::from(rustls::sign::CertifiedKey::new(chain, key));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider::default_provider()))
            .with_protocol_versions(tls)
            .unwrap()
            .with_client_cert_verifier(seen.clone())
            .with_cert_resolver(Arc::new(resolver));
        let client = kryos_tlsmem_open(conf);
        assert!(client > 0);
        Pair { client, server: rustls::ServerConnection::new(Arc::new(config)).unwrap(), seen }
    }

    impl Pair {
        /// Carries bytes both ways in pieces until nothing moves. The state of the client.
        fn run(&mut self, piece: usize) -> i64 {
            let mut buf = vec![0u8; piece];
            loop {
                let mut moved = false;
                loop {
                    let got = unsafe { kryos_tlsmem_take(self.client, pm(&mut buf), piece as i64) } as usize;
                    if got == 0 {
                        break;
                    }
                    moved = true;
                    let mut data = &buf[..got];
                    while !data.is_empty() && self.server.read_tls(&mut data).is_ok_and(|n| n > 0) {
                        let _ = self.server.process_new_packets();
                    }
                }
                let mut out = Vec::new();
                while self.server.wants_write() {
                    self.server.write_tls(&mut out).unwrap();
                }
                for c in out.chunks(piece) {
                    moved = true;
                    if unsafe { kryos_tlsmem_feed(self.client, p(c), n(c)) } != n(c) {
                        break;
                    }
                }
                if !moved {
                    return kryos_tlsmem_state(self.client);
                }
            }
        }
    }

    const BOTH: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
    const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    fn try_it(ca: &str, list: &str, name: &str, flags: i64, chain: &[&Made]) -> i64 {
        let c = conf(ca, None, list, name, flags);
        assert!(c > 0, "{c}");
        let mut answers = Vec::new();
        for tls in [TLS12, TLS13] {
            answers.push(pair(c, chain, tls).run(4096));
        }
        assert_eq!(answers[0], answers[1], "TLS 1.2 and 1.3 disagree");
        assert_eq!(kryos_tlsmem_free(c), 1);
        answers[0]
    }

    #[test]
    fn tls_session() {
        let ca = authority("test authority");
        let server = make(&spec("server"), Some(&ca));
        let mut old = spec("client");
        old.version = 1;
        let ours = make(&old, Some(&ca)); // like the client certificate of VPN Gate
        let key = pem("PRIVATE KEY", &ours.pkcs8);
        let cert = pems(&[&ours]);
        for (tls, version) in [(BOTH, 13), (TLS12, 12), (TLS13, 13)] {
            let c = conf(&pems(&[&ca]), Some((&cert, &key)), "", "", 0);
            for piece in [1usize, 100, 5000] {
                let mut t = pair(c, &[&server], tls);
                assert_eq!(kryos_tlsmem_state(t.client), 0);
                assert_eq!(unsafe { kryos_tlsmem_write(t.client, p(b"early"), 5) }, -1, "not before the handshake is done");
                assert_eq!(t.run(piece), 1);
                assert_eq!(kryos_tlsmem_version(t.client), version);
                assert_eq!(*t.seen.1.lock().unwrap(), ours.der, "the server saw our certificate");
                // our words arrive
                assert_eq!(unsafe { kryos_tlsmem_write(t.client, p(b"hello server"), 12) }, 12);
                t.run(piece);
                let mut got = [0u8; 100];
                let len = std::io::Read::read(&mut t.server.reader(), &mut got).unwrap();
                assert_eq!(&got[..len], b"hello server");
                // two records come out as two answers, a long one in parts
                t.server.writer().write_all(b"one").unwrap();
                t.server.writer().write_all(&[7; 150]).unwrap();
                t.run(piece);
                let mut read = |room: i64| unsafe {
                    let len = kryos_tlsmem_read(t.client, pm(&mut got), room);
                    got[..len as usize].to_vec()
                };
                assert_eq!(read(100), b"one");
                assert_eq!(read(100), [7; 100]);
                assert_eq!(read(100), [7; 50]);
                assert!(read(100).is_empty());
                // both sides find the same keys
                let label = b"EXPORTER-OpenVPN-datakeys";
                let (mut a, mut b) = ([0u8; 256], [0u8; 256]);
                assert_eq!(unsafe { kryos_tlsmem_export(t.client, p(label), n(label), pm(&mut a), 256) }, 1);
                t.server.export_keying_material(&mut b, label, None).unwrap();
                assert_eq!(a, b);
                assert_ne!(a, [0; 256]);
                // the server says goodbye
                t.server.send_close_notify();
                assert_eq!(t.run(piece), -SERVER_LEFT);
            }
            kryos_tlsmem_free(c);
        }
    }

    #[test]
    fn tls_versions() {
        let ca = authority("a");
        let server = make(&spec("server"), Some(&ca));
        for (flags, tls, want) in [
            (ONLY_12, TLS12, 1),
            (ONLY_13, TLS13, 1),
            (ONLY_12, BOTH, 1),
            (ONLY_13, TLS12, -NOTHING_IN_COMMON),
            (ONLY_12, TLS13, -NOTHING_IN_COMMON),
        ] {
            let c = conf(&pems(&[&ca]), None, "", "", flags);
            assert_eq!(pair(c, &[&server], tls).run(999), want, "{flags}");
            kryos_tlsmem_free(c);
        }
    }

    #[test]
    fn plaintext_piles_up_to_a_limit() {
        let ca = authority("a");
        let server = make(&spec("server"), Some(&ca));
        let c = conf(&pems(&[&ca]), None, "", "", 0);
        let mut t = pair(c, &[&server], BOTH);
        assert_eq!(t.run(4096), 1);
        let mut out = Vec::new();
        for _ in 0..10 {
            t.server.writer().write_all(&[5; 16000]).unwrap();
            t.server.write_tls(&mut out).unwrap();
        }
        // the caller who never reads is stopped, and goes on after reading
        let (mut fed, mut read, mut stops) = (0usize, 0usize, 0);
        let mut buf = vec![0u8; 20000];
        while fed < out.len() {
            let got = unsafe { kryos_tlsmem_feed(t.client, p(&out[fed..]), n(&out[fed..])) };
            assert!(got >= 0);
            fed += got as usize;
            stops += 1;
            loop {
                let got = unsafe { kryos_tlsmem_read(t.client, pm(&mut buf), 20000) } as usize;
                assert!(buf[..got].iter().all(|b| *b == 5));
                if got == 0 {
                    break;
                }
                read += got;
            }
        }
        assert_eq!(read, 160000);
        assert!(stops > 3, "{stops}");
        kryos_tlsmem_free(c);
    }

    #[test]
    fn broken_tls() {
        let ca = authority("a");
        let c = conf(&pems(&[&ca]), None, "", "", 0);
        for junk in [&b"HTTP/1.1 400 Bad Request\r\n\r\n"[..], &[0x16, 3, 3, 0xff, 0xff, 1, 2, 3], &[0x16, 3, 3, 0, 4, 99, 0, 0, 0], &[0xff; 200]] {
            let h = kryos_tlsmem_open(c);
            assert_eq!(unsafe { kryos_tlsmem_feed(h, p(junk), n(junk)) }, -1);
            assert_eq!(kryos_tlsmem_state(h), -BROKEN);
            assert_eq!(unsafe { kryos_tlsmem_feed(h, p(junk), n(junk)) }, -1);
            let mut text = [0u8; 200];
            let len = unsafe { kryos_tlsmem_error(h, pm(&mut text), 200) };
            assert!(len > 5 && text[..len as usize].iter().all(|b| (32..127).contains(b)));
            assert_eq!(unsafe { kryos_tlsmem_error(h, pm(&mut text), 3) }, 3);
            assert_eq!(unsafe { kryos_tlsmem_export(h, p(junk), 3, pm(&mut text), 32) }, 0);
            kryos_tlsmem_free(h);
            assert_eq!(kryos_tlsmem_state(h), -BROKEN);
        }
        for (what, why) in [(40u8, NOTHING_IN_COMMON), (70, NOTHING_IN_COMMON), (48, WE_ARE_REFUSED), (45, WE_ARE_REFUSED), (116, WE_ARE_REFUSED), (80, BROKEN)] {
            let h = kryos_tlsmem_open(c);
            let alert = [0x15, 3, 3, 0, 2, 2, what];
            unsafe { kryos_tlsmem_feed(h, p(&alert), 7) };
            assert_eq!(kryos_tlsmem_state(h), -why, "alert {what}");
            kryos_tlsmem_free(h);
        }
        kryos_tlsmem_free(c);
    }

    #[test]
    fn who_may_be_the_server() {
        let ca = authority("the authority");
        let other = authority("the authority"); // the same name, another key
        let ca_text = pems(&[&ca]);
        let made = |change: &dyn Fn(&mut Spec)| {
            let mut s = spec("vpn.example");
            change(&mut s);
            make(&s, Some(&ca))
        };
        let try_one = |m: &Made, name: &str, flags: i64| try_it(&ca_text, "", name, flags, &[m]);

        let bare = made(&|_| {});
        assert_eq!(try_one(&bare, "", 0), 1, "no extensions at all");
        assert_eq!(try_one(&bare, "", REMOTE_CERT_TLS), -NOT_A_SERVER);
        assert_eq!(try_one(&bare, "", FOR_SERVERS), -NOT_A_SERVER);
        assert_eq!(try_one(&bare, "", NS_CERT_TYPE), -NOT_A_SERVER);
        assert_eq!(try_it(&pems(&[&other]), "", "", 0, &[&bare]), -NOT_FROM_CA);
        assert_eq!(try_it(&pems(&[&authority("b")]), "", "", 0, &[&bare]), -NOT_FROM_CA);
        assert_eq!(try_it(&pems(&[&authority("b"), &other, &ca]), "", "", 0, &[&bare]), 1, "one of several");

        assert_eq!(try_one(&made(&|s| s.until = "210101000000Z"), "", 0), -EXPIRED);
        assert_eq!(try_one(&made(&|s| s.from = "480101000000Z"), "", 0), -NOT_YET_VALID);
        assert_eq!(try_one(&made(&|s| s.until = "20990101000000Z"), "", 0), 1);

        // purposes
        let server = made(&|s| s.extensions = vec![key_usage(0xa0), purpose(1)]);
        assert_eq!(try_one(&server, "", 0), 1);
        assert_eq!(try_one(&server, "", REMOTE_CERT_TLS), 1);
        assert_eq!(try_one(&server, "", FOR_SERVERS), 1);
        assert_eq!(try_one(&server, "", NS_CERT_TYPE), 1);
        assert_eq!(try_one(&server, "", 0xa0 << 16), 1, "remote-cert-ku a0");
        assert_eq!(try_one(&server, "", 0x88 << 16), -NOT_A_SERVER, "remote-cert-ku 88");
        assert_eq!(try_one(&server, "", 0x88 << 16 | 0xa0 << 24), 1, "remote-cert-ku 88 a0");
        assert_eq!(try_one(&bare, "", 0xa0 << 16), -NOT_A_SERVER);
        let client = made(&|s| s.extensions = vec![key_usage(0x80), purpose(2)]);
        for flags in [0, REMOTE_CERT_TLS, FOR_SERVERS, NS_CERT_TYPE] {
            assert_eq!(try_one(&client, "", flags), -NOT_A_SERVER, "a client's certificate");
        }
        let no_usage = made(&|s| s.extensions = vec![purpose(1)]);
        assert_eq!((try_one(&no_usage, "", 0), try_one(&no_usage, "", REMOTE_CERT_TLS), try_one(&no_usage, "", FOR_SERVERS)), (1, -NOT_A_SERVER, 1));
        assert_eq!(try_one(&made(&|s| s.extensions = vec![key_usage(0x06), purpose(1)]), "", 0), -NOT_A_SERVER, "signs certificates only");
        assert_eq!(try_one(&made(&|s| s.extensions = vec![key_usage(0x08)]), "", 0), 1);
        let ns = made(&|s| s.extensions = vec![netscape(0x40)]);
        assert_eq!((try_one(&ns, "", 0), try_one(&ns, "", NS_CERT_TYPE)), (1, 1));
        let ns = made(&|s| s.extensions = vec![netscape(0x80)]);
        assert_eq!((try_one(&ns, "", 0), try_one(&ns, "", NS_CERT_TYPE)), (-NOT_A_SERVER, -NOT_A_SERVER));

        // names
        let common = 2;
        assert_eq!(try_one(&bare, "CN=vpn.example", 1), 1);
        assert_eq!(try_one(&bare, "vpn.example", 1), -WRONG_NAME);
        assert_eq!(try_one(&bare, "vpn.example", common), 1);
        assert_eq!(try_one(&bare, "vpn.exampl", common), -WRONG_NAME);
        assert_eq!(try_one(&bare, "vpn.examplee", common), -WRONG_NAME);
        assert_eq!(try_one(&bare, "", common), -WRONG_NAME);
        assert_eq!(try_one(&bare, "vpn.", 3), 1);
        assert_eq!(try_one(&bare, "wpn.", 3), -WRONG_NAME);
        let nul = made(&|s| s.subject = cn("vpn.example\0.evil"));
        assert_eq!(try_one(&nul, "vpn.example", common), -WRONG_NAME);
        let nameless = made(&|s| s.subject = name(&[(&[0x55, 4, 10], "vpn.example")]));
        assert_eq!(try_one(&nameless, "vpn.example", common), -WRONG_NAME);
        assert_eq!(try_one(&nameless, "O=vpn.example", 1), 1);
        let two = made(&|s| s.subject = name(&[(&[0x55, 4, 3], "first"), (&[0x55, 4, 3], "last")]));
        assert_eq!((try_one(&two, "last", common), try_one(&two, "first", common)), (1, -WRONG_NAME));

        // version 1, straight from the authority
        let old = made(&|s| s.version = 1);
        assert_eq!(try_one(&old, "", 0), 1);
        assert_eq!(try_one(&old, "vpn.example", common), 1);
        assert_eq!(try_one(&old, "", REMOTE_CERT_TLS), -NOT_A_SERVER);
        assert_eq!(try_it(&pems(&[&other]), "", "", 0, &[&old]), -NOT_FROM_CA);
        assert_eq!(try_it(&pems(&[&authority("b")]), "", "", 0, &[&old]), -NOT_FROM_CA);
        assert_eq!(try_one(&made(&|s| (s.version, s.until) = (1, "210101000000Z")), "", 0), -EXPIRED);
        assert_eq!(try_one(&made(&|s| (s.version, s.method) = (1, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1])), "", 0), -CERT_TOO_OLD_KIND, "ECDSA with SHA-1");

        // the authority's key under another name, and an authority past its time
        let renamed = Made { der: vec![], subject: cn("somebody else"), pkcs8: ca.pkcs8.clone() };
        let mut s = spec("vpn.example");
        s.version = 1;
        assert_eq!(try_one(&make(&s, Some(&renamed)), "", 0), -NOT_FROM_CA);
        let mut late = spec("late");
        (late.extensions, late.until) = (vec![is_ca()], "210101000000Z");
        let late = make(&late, None);
        assert_eq!(try_it(&pems(&[&late]), "", "", 0, &[&make(&s, Some(&late))]), -EXPIRED);

        // the server's certificate is itself the given authority
        assert_eq!(try_one(&ca, "", 0), 1);
        let alone = make(&spec("alone"), None);
        assert_eq!(try_it(&pems(&[&alone]), "", "", 0, &[&alone]), 1, "signed by itself, not marked as an authority");
        assert_eq!(try_one(&alone, "", 0), -NOT_FROM_CA);
        let mut s = spec("alone");
        s.until = "210101000000Z";
        let late = make(&s, None);
        assert_eq!(try_it(&pems(&[&late]), "", "", 0, &[&late]), -EXPIRED);
        // marked as an authority but only signed by the given one
        assert_eq!(try_one(&made(&|s| s.extensions = vec![is_ca()]), "", 0), 1);
        assert_eq!(try_one(&made(&|s| s.extensions = vec![is_ca(), purpose(2)]), "", 0), -NOT_A_SERVER, "for clients only");
        assert_eq!(try_one(&made(&|s| s.extensions = vec![is_ca(), extension(&[0x2a, 3, 4], true, b"x")]), "", 0), -CERT_BAD, "a critical extension nobody knows");
        assert_eq!(try_one(&made(&|s| s.extensions = vec![extension(&[0x2a, 3, 4], true, b"x")]), "", 0), -CERT_BAD);

        // over one between
        let mut s = spec("between");
        s.extensions = vec![is_ca()];
        let between = make(&s, Some(&ca));
        let far = make(&spec("far"), Some(&between));
        assert_eq!(try_it(&ca_text, "", "", 0, &[&far, &between]), 1);
        assert_eq!(try_it(&ca_text, "", "", 0, &[&far]), -NOT_FROM_CA, "the one between is missing");
        assert_eq!(try_it(&pems(&[&between]), "", "", 0, &[&far]), 1);
        let from_a_server = make(&spec("evil"), Some(&bare));
        assert_ne!(try_it(&ca_text, "", "", 0, &[&from_a_server, &bare]), 1, "a server's certificate signs nothing");
    }

    #[test]
    fn withdrawn_certificates() {
        let ca = authority("a");
        let mut s = spec("server");
        s.serial = vec![0, 0x91, 2, 3];
        let server = make(&s, Some(&ca));
        let list = |version: bool, issuer: &[u8], serials: &[&[u8]], next: bool, broken: bool| {
            let version = if version { tlv(INT, &[&[1]]) } else { vec![] };
            let method = tlv(SEQ, &[&tlv(OID, &[ECDSA_SHA256])]);
            let entries: Vec<u8> =
                serials.iter().flat_map(|s| tlv(SEQ, &[&tlv(INT, &[s]), &when("210101000000Z")])).collect();
            let entries = if entries.is_empty() { vec![] } else { tlv(SEQ, &[&entries]) };
            let next = if next { when("220101000000Z") } else { vec![] };
            let tbs = tlv(SEQ, &[&version, &method, issuer, &when("210101000000Z"), &next, &entries]);
            let mut der = tlv(SEQ, &[&tbs, &method, &tlv(BITS, &[&[0, 1, 2]])]);
            if broken {
                der.truncate(der.len() / 2);
            }
            pem("X509 CRL", &der)
        };
        let ca_text = pems(&[&ca]);
        let run = |list: &str| try_it(&ca_text, list, "", 0, &[&server]);
        let hit: &[&[u8]] = &[&[5], &[0, 0x91, 2, 3], &[9]];
        for version in [true, false] {
            for next in [true, false] {
                assert_eq!(run(&list(version, &ca.subject, hit, next, false)), -WITHDRAWN);
                assert_eq!(run(&list(version, &ca.subject, &[&[5], &[0x11]], next, false)), 1);
                assert_eq!(run(&list(version, &ca.subject, &[], next, false)), 1, "an empty list");
                assert_eq!(run(&list(version, &cn("b"), hit, next, false)), 1, "another authority's");
            }
        }
        for bad in [list(true, &ca.subject, hit, true, true), "nonsense".into(), ca_text.clone()] {
            assert_eq!(conf(&ca_text, None, &bad, "", 0), -LIST_UNREADABLE);
        }
    }

    #[test]
    fn unusable_texts() {
        let ca = authority("a");
        let ours = make(&spec("c"), Some(&ca));
        let (ca_text, cert, key) = (pems(&[&ca]), pems(&[&ours]), pem("PRIVATE KEY", &ours.pkcs8));
        let all = |ca: &str, cert: &str, key: &str| {
            let c = conf(ca, Some((cert, key)), "", "", 0);
            if c > 0 {
                kryos_tlsmem_free(c);
            }
            c.min(1)
        };
        assert_eq!(all(&ca_text, &cert, &key), 1);
        assert_eq!(all(&format!("Certificate:\n    Data:\n{ca_text}"), &format!("Bag\n{cert}"), &key), 1, "words around it");
        assert_eq!(all(&ca_text.replace('\n', "\r\n"), &cert.replace('\n', "\r\n"), &key.replace('\n', "\r\n")), 1);
        assert_eq!(all("", &cert, &key), -CA_UNREADABLE);
        assert_eq!(all("hello", &cert, &key), -CA_UNREADABLE);
        assert_eq!(all(&ca_text[..200], &cert, &key), -CA_UNREADABLE);
        assert_eq!(all(&key, &cert, &key), -CA_UNREADABLE);
        assert_eq!(all(&ca_text, "", &key), -CERT_UNREADABLE);
        assert_eq!(all(&ca_text, "x", &key), -CERT_UNREADABLE);
        assert_eq!(all(&ca_text, &cert, ""), -KEY_UNUSABLE);
        assert_eq!(all(&ca_text, &cert, &cert), -KEY_UNUSABLE);
        assert_eq!(all(&ca_text, &cert, &pem("PRIVATE KEY", b"nonsense")), -KEY_UNUSABLE);
        assert_eq!(all(&ca_text, &cert, &pem("ENCRYPTED PRIVATE KEY", b"nonsense")), -KEY_LOCKED);
        let locked = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(all(&ca_text, &cert, locked), -KEY_LOCKED);
        assert_eq!(all(&ca_text, &cert, &pem("PRIVATE KEY", &ca.pkcs8)), -KEY_OTHER);
        unsafe {
            assert_eq!(kryos_tlsmem_conf(0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0), -CA_UNREADABLE);
            assert_eq!(kryos_tlsmem_conf(p(ca_text.as_bytes()), -1, 0, 0, 0, 0, 0, 0, 0, 0, 0), -CA_UNREADABLE);
            assert_eq!(kryos_tlsmem_conf(p(ca_text.as_bytes()), n(ca_text.as_bytes()), 0, 9, 0, 0, 0, 0, 0, 0, 0), -CERT_UNREADABLE);
        }
    }

    #[test]
    fn names_as_openssl_prints_them() {
        let set = |fields: &[(&[u8], u8, &[u8])]| -> Vec<u8> {
            let pairs: Vec<u8> = fields.iter().flat_map(|(id, tag, v)| tlv(SEQ, &[&tlv(OID, &[id]), &tlv(*tag, &[v])])).collect();
            tlv(SET, &[&pairs])
        };
        let mail = hex("2a864886f70d010901");
        let subject = tlv(
            SEQ,
            &[
                &set(&[(&[0x55, 4, 6], 19, b"US")]),
                &set(&[(&[0x55, 4, 8], 12, "K\u{e4}rnten".as_bytes())]),
                &set(&[(&[0x55, 4, 10], 20, b"Caf\xe9 \\ Co, \"x\"")]),
                &set(&[(&[0x55, 4, 11], 30, &[0, b'A', 0x20, 0xac])]),
                &set(&[(&[0x55, 4, 3], 12, b"a\x01b\x7f"), (&mail, 22, b"me@example")]),
                &set(&[(&[0x2a, 3, 0x86, 0x48], 12, b"odd")]),
                &set(&[(&[0x55, 4, 41], 12, b"EasyRSA")]),
            ],
        );
        let (whole, common) = names_of(&subject).unwrap();
        assert_eq!(
            whole,
            "C=US, ST=K\u{e4}rnten, O=Caf\u{e9} \\\\ Co, \"x\", OU=A\u{20ac}, CN=a\\01b\\7F + emailAddress=me@example, 1.2.3.840=odd, name=EasyRSA"
        );
        assert_eq!(common.as_deref(), Some("a_b_"));
    }

    #[test]
    fn times() {
        let t = |tag: u8, text: &str| time_of((tag, text.as_bytes(), &[]));
        assert_eq!(t(0x17, "700101000000Z"), Some(0));
        assert_eq!(t(0x17, "000229123456Z"), Some(951827696));
        assert_eq!(t(0x18, "20380119031408Z"), Some(1 << 31));
        assert_eq!(t(0x18, "20000301000000Z"), Some(951868800));
        assert_eq!(t(0x18, "19691231235959Z"), Some(-1));
        assert_eq!(t(0x17, "491231235959Z"), Some(2524607999));
        assert_eq!(t(0x17, "500101000000Z"), Some(-631152000));
        for (tag, bad) in [(0x17, "7001010000Z"), (0x17, "700101000000"), (0x18, "700101000000Z"), (0x17, "701301000000Z"), (0x17, "700100000000Z"), (0x17, "+00101000000Z"), (0x17, "70010100000\u{e9}Z"), (4, "700101000000Z"), (0x17, "")] {
            assert_eq!(t(tag, bad), None, "{bad}");
        }
    }

    #[test]
    fn mangled_certificates_do_no_harm() {
        // whatever a server sends as a certificate: an answer, never a panic
        let ca = authority("a");
        let mut s = spec("server");
        s.extensions = vec![key_usage(0xa0), purpose(1), netscape(0x40)];
        let good = make(&s, Some(&ca)).der;
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let mut x = 12345u32;
        let mut next = |most: usize| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 8) as usize % most
        };
        let mut read = 0;
        let bad = catch_unwind(AssertUnwindSafe(|| {
            for round in 0..200_000 {
                let mut der = good.clone();
                for _ in 0..1 + round % 4 {
                    let at = next(der.len());
                    match next(4) {
                        0 => der[at] = next(256) as u8,
                        1 => der[at] ^= 1 << next(8),
                        2 => der.truncate(at.max(1)),
                        _ => der.insert(at, next(256) as u8),
                    }
                }
                if let Some(c) = read_cert(&der) {
                    let _ = (names_of(c.subject), c.key_bits(), c.in_time(0));
                    read += 1;
                }
                let _ = read_list(&der);
            }
        }));
        std::panic::set_hook(quiet);
        assert!(bad.is_ok());
        assert!(read > 1000, "{read}");
    }
}
