// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The keys of OpenVPN's data channel: how they come about, and what they do to packets.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use aes_gcm::aead::AeadInOut;
use aes_gcm::aead::consts::U12;
use hmac::{Hmac, Mac};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cipher {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
}

const CIPHERS: [(Cipher, &str, usize); 7] = [
    (Cipher::Aes128Gcm, "AES-128-GCM", 16),
    (Cipher::Aes192Gcm, "AES-192-GCM", 24),
    (Cipher::Aes256Gcm, "AES-256-GCM", 32),
    (Cipher::ChaCha20Poly1305, "CHACHA20-POLY1305", 32),
    (Cipher::Aes128Cbc, "AES-128-CBC", 16),
    (Cipher::Aes192Cbc, "AES-192-CBC", 24),
    (Cipher::Aes256Cbc, "AES-256-CBC", 32),
];

impl Cipher {
    pub fn parse(name: &str) -> Option<Cipher> {
        CIPHERS.iter().find(|(_, known, _)| known.eq_ignore_ascii_case(name)).map(|(cipher, ..)| *cipher)
    }

    fn row(self) -> &'static (Cipher, &'static str, usize) {
        CIPHERS.iter().find(|(cipher, ..)| *cipher == self).expect("all are in the list")
    }

    pub fn name(self) -> &'static str {
        self.row().1
    }

    pub fn key_len(self) -> usize {
        self.row().2
    }

    pub fn is_aead(self) -> bool {
        !matches!(self, Cipher::Aes128Cbc | Cipher::Aes192Cbc | Cipher::Aes256Cbc)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

const DIGESTS: [(Digest, &str, usize); 4] = [(Digest::Sha1, "SHA1", 20), (Digest::Sha256, "SHA256", 32), (Digest::Sha384, "SHA384", 48), (Digest::Sha512, "SHA512", 64)];

impl Digest {
    pub fn parse(name: &str) -> Option<Digest> {
        DIGESTS.iter().find(|(_, known, _)| known.eq_ignore_ascii_case(name)).map(|(digest, ..)| *digest)
    }

    pub fn name(self) -> &'static str {
        DIGESTS.iter().find(|(digest, ..)| *digest == self).expect("all are in the list").1
    }

    pub fn len(self) -> usize {
        DIGESTS.iter().find(|(digest, ..)| *digest == self).expect("all are in the list").2
    }

    pub fn hmac(self) -> ring::hmac::Algorithm {
        match self {
            Digest::Sha1 => ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => ring::hmac::HMAC_SHA256,
            Digest::Sha384 => ring::hmac::HMAC_SHA384,
            Digest::Sha512 => ring::hmac::HMAC_SHA512,
        }
    }
}

/// P_hash of TLS 1.0 (RFC 2246, section 5), XORed into `out`.
fn p_hash(mac: &dyn Fn(&[&[u8]]) -> Vec<u8>, seed: &[u8], out: &mut [u8]) {
    let mut a = mac(&[seed]);
    for piece in out.chunks_mut(a.len()) {
        for (to, from) in piece.iter_mut().zip(mac(&[&a, seed])) {
            *to ^= from;
        }
        a = mac(&[&a]);
    }
}

/// The pseudo-random function of TLS 1.0, which OpenVPN's key method 2 still uses.
pub fn prf(secret: &[u8], label: &str, seeds: &[&[u8]], out: &mut [u8]) {
    let mut seed = label.as_bytes().to_vec();
    seeds.iter().for_each(|piece| seed.extend_from_slice(piece));
    out.fill(0);
    let half = secret.len().div_ceil(2);
    let (first, second) = (secret[..half].to_vec(), secret[secret.len() - half..].to_vec());
    p_hash(
        &|pieces| {
            let mut mac = <Hmac<md5::Md5> as KeyInit>::new_from_slice(&first).expect("any length will do");
            pieces.iter().for_each(|piece| mac.update(piece));
            mac.finalize().into_bytes().to_vec()
        },
        &seed,
        out,
    );
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &second);
    p_hash(
        &|pieces| {
            let mut mac = ring::hmac::Context::with_key(&key);
            pieces.iter().for_each(|piece| mac.update(piece));
            mac.sign().as_ref().to_vec()
        },
        &seed,
        out,
    );
}

/// The keys of both directions: 64 bytes for the cipher and 64 for the HMAC, first those of
/// the client's packets, then those of the server's.
pub type Material = [u8; 256];

/// What a client says of itself for the old derivation.
pub struct ClientSecret {
    pub pre_master: [u8; 48],
    pub random1: [u8; 32],
    pub random2: [u8; 32],
}

/// Key method 2 without the exporter of TLS.
pub fn derive(client: &ClientSecret, random1: &[u8; 32], random2: &[u8; 32], client_sid: &[u8; 8], server_sid: &[u8; 8]) -> Material {
    let mut master = [0u8; 48];
    prf(&client.pre_master, "OpenVPN master secret", &[&client.random1, random1], &mut master);
    let mut keys = [0u8; 256];
    prf(&master, "OpenVPN key expansion", &[&client.random2, random2, client_sid, server_sid], &mut keys);
    keys
}

enum Aes {
    K128(aes::Aes128),
    K192(aes::Aes192),
    K256(aes::Aes256),
}

/// Does something with the block cipher, whatever the length of its key.
macro_rules! with_aes {
    ($aes:expr, $cipher:ident => $work:expr) => {
        match $aes {
            Aes::K128($cipher) => $work,
            Aes::K192($cipher) => $work,
            Aes::K256($cipher) => $work,
        }
    };
}

enum Work {
    Ring { key: LessSafeKey, iv: [u8; 8] },
    Gcm192 { key: Box<aes_gcm::AesGcm<aes::Aes192, U12>>, iv: [u8; 8] },
    Cbc { aes: Box<Aes>, mac: ring::hmac::Key, len: usize },
}

/// The key of one direction.
pub struct DataKey(Work);

const TAG: usize = 16;

impl DataKey {
    /// The key for the packets of the server or of the client.
    pub fn new(cipher: Cipher, digest: Digest, material: &Material, of_server: bool) -> DataKey {
        let half = &material[if of_server { 128 } else { 0 }..][..128];
        let key = &half[..cipher.key_len()];
        let iv: [u8; 8] = half[64..72].try_into().expect("eight bytes");
        let ring = |algorithm| Work::Ring { key: LessSafeKey::new(UnboundKey::new(algorithm, key).expect("the right length")), iv };
        DataKey(match cipher {
            Cipher::Aes128Gcm => ring(&aead::AES_128_GCM),
            Cipher::Aes256Gcm => ring(&aead::AES_256_GCM),
            Cipher::ChaCha20Poly1305 => ring(&aead::CHACHA20_POLY1305),
            Cipher::Aes192Gcm => Work::Gcm192 { key: Box::new(KeyInit::new_from_slice(key).expect("the right length")), iv },
            _ => {
                let aes = match cipher {
                    Cipher::Aes128Cbc => Aes::K128(KeyInit::new_from_slice(key).expect("the right length")),
                    Cipher::Aes192Cbc => Aes::K192(KeyInit::new_from_slice(key).expect("the right length")),
                    _ => Aes::K256(KeyInit::new_from_slice(key).expect("the right length")),
                };
                Work::Cbc { aes: Box::new(aes), mac: ring::hmac::Key::new(digest.hmac(), &half[64..64 + digest.len()]), len: digest.len() }
            }
        })
    }

    fn nonce(id: u32, iv: &[u8; 8]) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&id.to_be_bytes());
        nonce[4..].copy_from_slice(iv);
        nonce
    }

    /// Adds a packet to `out`: the head, then what the cipher makes of the number and the data.
    /// A head of four bytes, with a peer id, is authenticated by the newer ciphers; the older
    /// head of one byte is not.
    pub fn seal(&self, head: &[u8], id: u32, data: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(head);
        match &self.0 {
            Work::Cbc { aes, mac, len } => {
                let tag = out.len();
                let iv: [u8; 16] = crate::util::random();
                out.resize(tag + len, 0);
                out.extend_from_slice(&iv);
                let body = out.len();
                let plain = 4 + data.len();
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(data);
                out.resize(body + (plain / 16 + 1) * 16, 0);
                with_aes!(&**aes, cipher => {
                    cbc::Encryptor::inner_iv_init(cipher.clone(), &iv.into()).encrypt_padded::<Pkcs7>(&mut out[body..], plain).expect("there is room");
                });
                let sum = ring::hmac::sign(mac, &out[tag + len..]);
                out[tag..tag + len].copy_from_slice(sum.as_ref());
            }
            Work::Ring { key, iv } => {
                out.extend_from_slice(&id.to_be_bytes());
                let from = if head.len() == 4 { start } else { start + head.len() };
                let known: Vec<u8> = out[from..].to_vec();
                let body = out.len() + TAG;
                out.resize(body, 0);
                out.extend_from_slice(data);
                let nonce = Nonce::assume_unique_for_key(DataKey::nonce(id, iv));
                let tag = key.seal_in_place_separate_tag(nonce, Aad::from(known), &mut out[body..]).expect("not too long");
                out[body - TAG..body].copy_from_slice(tag.as_ref());
            }
            Work::Gcm192 { key, iv } => {
                out.extend_from_slice(&id.to_be_bytes());
                let from = if head.len() == 4 { start } else { start + head.len() };
                let known: Vec<u8> = out[from..].to_vec();
                let body = out.len() + TAG;
                out.resize(body, 0);
                out.extend_from_slice(data);
                let tag = key.encrypt_inout_detached(&DataKey::nonce(id, iv).into(), &known, (&mut out[body..]).into()).expect("not too long");
                out[body - TAG..body].copy_from_slice(&tag);
            }
        }
    }

    /// Opens a packet with a head of `head` bytes, with the help of `buffer`; gives its number
    /// and its data.
    pub fn open<'a>(&self, packet: &[u8], head: usize, buffer: &'a mut [u8]) -> Option<(u32, &'a mut [u8])> {
        let body = packet.get(head..)?;
        match &self.0 {
            Work::Cbc { aes, mac, len } => {
                let (tag, rest) = body.split_at_checked(*len)?;
                ring::hmac::verify(mac, rest, tag).ok()?;
                let (iv, sealed) = rest.split_at_checked(16)?;
                let space = buffer.get_mut(..sealed.len())?;
                space.copy_from_slice(sealed);
                let plain = with_aes!(&**aes, cipher => {
                    cbc::Decryptor::inner_iv_slice_init(cipher.clone(), iv).ok()?.decrypt_padded::<Pkcs7>(space).ok()?.len()
                });
                let (id, data) = space[..plain].split_at_mut_checked(4)?;
                Some((u32::from_be_bytes(id.try_into().expect("four bytes")), data))
            }
            Work::Ring { .. } | Work::Gcm192 { .. } => {
                let (id, rest) = body.split_at_checked(4)?;
                let id = u32::from_be_bytes(id.try_into().expect("four bytes"));
                let known = &packet[if head == 4 { 0 } else { head }..head + 4];
                let (tag, sealed) = rest.split_at_checked(TAG)?;
                match &self.0 {
                    Work::Ring { key, iv } => {
                        let space = buffer.get_mut(..sealed.len() + TAG)?;
                        space[..sealed.len()].copy_from_slice(sealed);
                        space[sealed.len()..].copy_from_slice(tag);
                        let nonce = Nonce::assume_unique_for_key(DataKey::nonce(id, iv));
                        Some((id, key.open_in_place(nonce, Aad::from(known), space).ok()?))
                    }
                    Work::Gcm192 { key, iv } => {
                        let space = buffer.get_mut(..sealed.len())?;
                        space.copy_from_slice(sealed);
                        let tag = tag.try_into().expect("sixteen bytes");
                        key.decrypt_inout_detached(&DataKey::nonce(id, iv).into(), known, space.into(), tag).ok()?;
                        Some((id, space))
                    }
                    Work::Cbc { .. } => unreachable!("dealt with above"),
                }
            }
        }
    }
}

/// Which packets have come already: over UDP a window of 64 as OpenVPN has it, over TCP each
/// has to follow the one before.
#[derive(Default)]
pub struct Window {
    highest: u32,
    seen: u64,
    strict: bool,
}

impl Window {
    pub fn new(strict: bool) -> Window {
        Window { strict, ..Window::default() }
    }

    /// Whether a packet with this number is new. Ask only about packets that are genuine.
    pub fn take(&mut self, id: u32) -> bool {
        if id == 0 {
            return false;
        }
        if self.strict {
            let next = id == self.highest.wrapping_add(1);
            if next {
                self.highest = id;
            }
            return next;
        }
        if id > self.highest {
            let ahead = id - self.highest;
            self.seen = if ahead >= 64 { 0 } else { self.seen << ahead };
            self.seen |= 1;
            self.highest = id;
            return true;
        }
        let behind = self.highest - id;
        if behind >= 64 || self.seen >> behind & 1 == 1 {
            return false;
        }
        self.seen |= 1 << behind;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prf_gives_what_others_got() {
        // The test vector for TLS 1.0 that implementations of it carry.
        let mut out = [0u8; 104];
        prf(&[0xab; 48], "PRF Testvector", &[&[0xcd; 64]], &mut out);
        let known = "d3d4d1e349b5d515044666d51de32bab258cb521b6b053463e354832fd976754443bcf9a296519bc289abcbc\
                     1187e4ebd31e602353776c408aafb74cbc85eff69255f9788faa184cbb957a9819d84a5d7eb006eb459d3ae8\
                     de9810454b8b2d8f1afbc655a8c9a013";
        assert_eq!(crate::util::hex(&out), known);
    }

    #[test]
    fn every_cipher_opens_what_it_has_sealed_and_nothing_else() {
        let material: Material = std::array::from_fn(|at| at as u8);
        for (cipher, name, _) in CIPHERS {
            for head in [&[0x48, 0, 0, 7][..], &[0x30][..]] {
                let ours = DataKey::new(cipher, Digest::Sha256, &material, true);
                let theirs = DataKey::new(cipher, Digest::Sha256, &material, false);
                for len in [0, 1, 15, 16, 1400] {
                    let data = vec![7u8; len];
                    let mut packet = Vec::new();
                    ours.seal(head, 9, &data, &mut packet);
                    let mut buffer = vec![0u8; 2000];
                    let (id, plain) = ours.open(&packet, head.len(), &mut buffer).expect(name);
                    assert_eq!((id, &*plain), (9, &data[..]), "{name}");
                    assert!(theirs.open(&packet, head.len(), &mut buffer).is_none(), "{name}: the other direction has a key of its own");
                    for at in [head.len(), packet.len() - 1] {
                        packet[at] ^= 1;
                        assert!(ours.open(&packet, head.len(), &mut buffer).is_none(), "{name}: one bit changed at {at}");
                        packet[at] ^= 1;
                    }
                    assert!(ours.open(&packet[..head.len() + 3], head.len(), &mut buffer).is_none());
                }
            }
        }
    }

    #[test]
    fn a_window_takes_each_number_once() {
        let mut window = Window::new(false);
        assert!(!window.take(0));
        assert!(window.take(1) && window.take(3) && window.take(2));
        assert!(!window.take(1) && !window.take(2) && !window.take(3));
        assert!(window.take(100) && !window.take(36) && window.take(37) && !window.take(37));
        let mut strict = Window::new(true);
        assert!(strict.take(1) && !strict.take(1) && !strict.take(3) && strict.take(2));
    }
}
