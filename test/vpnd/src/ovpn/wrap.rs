// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! What protects the packets of OpenVPN's control channel besides TLS: nothing, an HMAC
//! (tls-auth), encryption with one key for all (tls-crypt), or with one for each client
//! (tls-crypt-v2).

use aes::cipher::{KeyIvInit, StreamCipher};
use ring::hmac;

use super::keys::{Digest, Window};
use crate::util::{b64, hex, random};

/// 2048 bits that both sides know: for each direction 64 bytes for a cipher and 64 for an HMAC.
#[derive(Clone)]
pub struct StaticKey(pub [u8; 256]);

impl StaticKey {
    pub fn generate() -> StaticKey {
        let mut key = [0u8; 256];
        key.chunks_mut(32).for_each(|piece| piece.copy_from_slice(&random::<32>()));
        StaticKey(key)
    }

    /// Reads the text of a key file, which only clients have to.
    #[allow(dead_code)]
    pub fn parse(text: &str) -> Option<StaticKey> {
        let body = text.split("-----BEGIN OpenVPN Static key V1-----").nth(1)?.split("-----END").next()?;
        let digits: Vec<u8> = body.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
        let bytes: Option<Vec<u8>> = digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect();
        Some(StaticKey(bytes?.try_into().ok()?))
    }

    pub fn text(&self) -> String {
        let lines: String = self.0.chunks(16).map(|line| hex(line) + "\n").collect();
        format!("-----BEGIN OpenVPN Static key V1-----\n{lines}-----END OpenVPN Static key V1-----\n")
    }

    fn cipher(&self, half: usize) -> [u8; 32] {
        self.0[half * 128..][..32].try_into().expect("32 bytes")
    }

    fn mac(&self, half: usize, digest: Digest) -> hmac::Key {
        hmac::Key::new(digest.hmac(), &self.0[half * 128 + 64..][..digest.len()])
    }

    pub fn xor(&self, other: &[u8; 256]) -> StaticKey {
        StaticKey(std::array::from_fn(|at| self.0[at] ^ other[at]))
    }
}

/// The server's key for tls-crypt-v2: with it the server opens the key that each client brings.
#[derive(Clone)]
pub struct WrapKey([u8; 128]);

impl WrapKey {
    pub fn generate() -> WrapKey {
        let key = StaticKey::generate();
        WrapKey(key.0[..128].try_into().expect("128 bytes"))
    }

    fn mac(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &self.0[64..96])
    }

    fn cipher(&self, tag: &[u8], data: &mut [u8]) {
        ctr(&self.0[..32], tag, data);
    }

    /// A key for one client, and the text of its key file.
    pub fn client(&self) -> (StaticKey, String) {
        let key = StaticKey::generate();
        let mut inside = key.0.to_vec();
        // What the server learns about the client from its key: when it was made.
        inside.push(1);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
        inside.extend_from_slice(&now.to_be_bytes());
        let len = ((32 + inside.len() + 2) as u16).to_be_bytes();
        let mut mac = hmac::Context::with_key(&self.mac());
        mac.update(&len);
        mac.update(&inside);
        let tag = mac.sign();
        self.cipher(&tag.as_ref()[..16], &mut inside);
        let mut both = key.0.to_vec();
        both.extend_from_slice(tag.as_ref());
        both.extend_from_slice(&inside);
        both.extend_from_slice(&len);
        let lines: String = b64(&both).as_bytes().chunks(64).map(|line| String::from_utf8_lossy(line).into_owned() + "\n").collect();
        (key, format!("-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{lines}-----END OpenVPN tls-crypt-v2 client key-----\n"))
    }

    /// Opens the wrapped key at the end of a client's packet; gives it and where it begins.
    pub fn open(&self, packet: &[u8]) -> Option<(StaticKey, usize)> {
        let len = usize::from(u16::from_be_bytes(packet[packet.len().checked_sub(2)?..].try_into().ok()?));
        let from = packet.len().checked_sub(len)?;
        let (tag, rest) = packet[from..].split_at_checked(32)?;
        let mut inside = rest.get(..rest.len().checked_sub(2)?)?.to_vec();
        self.cipher(&tag[..16], &mut inside);
        let mut mac = hmac::Context::with_key(&self.mac());
        mac.update(&packet[packet.len() - 2..]);
        mac.update(&inside);
        if mac.sign().as_ref() != tag {
            return None;
        }
        Some((StaticKey(inside.get(..256)?.try_into().ok()?), from))
    }

    /// The key in a client's key file.
    #[cfg(test)]
    fn read_client(text: &str) -> Option<(StaticKey, Vec<u8>)> {
        let body: String = text.lines().filter(|line| !line.starts_with("-----")).collect();
        let bytes = crate::util::unb64(&body)?;
        Some((StaticKey(bytes[..256].try_into().ok()?), bytes[256..].to_vec()))
    }
}

fn ctr(key: &[u8], iv: &[u8], data: &mut [u8]) {
    ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv).expect("32 and 16 bytes").apply_keystream(data);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Plain,
    Auth(Digest),
    Crypt,
}

/// The protection of the control packets of one session, seen from the server or the client.
pub struct Wrap {
    kind: Kind,
    keys: Option<(StaticKey, bool)>,
    next: u32,
    time: u32,
    window: Window,
    peer_time: u32,
}

impl Wrap {
    /// `server` says which half of the key is for sending.
    pub fn new(kind: Kind, key: Option<StaticKey>, server: bool) -> Wrap {
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs() as u32);
        Wrap { kind, keys: key.map(|key| (key, server)), next: 1, time, window: Window::new(false), peer_time: 0 }
    }

    /// The number of the next packet; the first one of a session may have been sent by others.
    pub fn from(mut self, next: u32) -> Wrap {
        self.next = next;
        self
    }

    /// How many bytes it adds to a packet.
    pub fn overhead(&self) -> usize {
        match self.kind {
            Kind::Plain => 0,
            Kind::Auth(digest) => digest.len() + 8,
            Kind::Crypt => 40,
        }
    }

    pub fn seal(&mut self, first: u8, sid: &[u8; 8], rest: &[u8]) -> Vec<u8> {
        let mut out = vec![first];
        out.extend_from_slice(sid);
        let mut number = self.next.to_be_bytes().to_vec();
        number.extend_from_slice(&self.time.to_be_bytes());
        self.next += u32::from(self.kind != Kind::Plain);
        match (&self.keys, self.kind) {
            (Some((key, server)), Kind::Auth(digest)) => {
                let mut mac = hmac::Context::with_key(&key.mac(usize::from(!*server), digest));
                mac.update(&number);
                mac.update(&out);
                mac.update(rest);
                out.extend_from_slice(mac.sign().as_ref());
                out.extend_from_slice(&number);
                out.extend_from_slice(rest);
            }
            (Some((key, server)), Kind::Crypt) => {
                let half = usize::from(!*server);
                out.extend_from_slice(&number);
                let mut mac = hmac::Context::with_key(&key.mac(half, Digest::Sha256));
                mac.update(&out);
                mac.update(rest);
                let tag = mac.sign();
                let mut sealed = rest.to_vec();
                ctr(&key.cipher(half), &tag.as_ref()[..16], &mut sealed);
                out.extend_from_slice(tag.as_ref());
                out.extend_from_slice(&sealed);
            }
            _ => out.extend_from_slice(rest),
        }
        out
    }

    /// Takes the protection off a packet: what comes after the first byte and the session id, or
    /// none if it is not genuine. `fresh` says whether to look for packets that come again,
    /// which only a server that knows the session can.
    pub fn open(&mut self, packet: &[u8], fresh: bool) -> Option<Vec<u8>> {
        let (head, rest) = packet.split_at_checked(9)?;
        let (opened, number) = match (&self.keys, self.kind) {
            (Some((key, server)), Kind::Auth(digest)) => {
                let (tag, rest) = rest.split_at_checked(digest.len())?;
                let (number, rest) = rest.split_at_checked(8)?;
                let mut mac = hmac::Context::with_key(&key.mac(usize::from(*server), digest));
                mac.update(number);
                mac.update(head);
                mac.update(rest);
                if mac.sign().as_ref() != tag {
                    return None;
                }
                (rest.to_vec(), number)
            }
            (Some((key, server)), Kind::Crypt) => {
                let half = usize::from(*server);
                let (number, rest) = rest.split_at_checked(8)?;
                let (tag, sealed) = rest.split_at_checked(32)?;
                let mut plain = sealed.to_vec();
                ctr(&key.cipher(half), &tag[..16], &mut plain);
                let mut mac = hmac::Context::with_key(&key.mac(half, Digest::Sha256));
                mac.update(head);
                mac.update(number);
                mac.update(&plain);
                if mac.sign().as_ref() != tag {
                    return None;
                }
                (plain, number)
            }
            _ => return Some(rest.to_vec()),
        };
        if fresh {
            let part = |at: usize| u32::from_be_bytes(number[at..at + 4].try_into().expect("four bytes"));
            let (id, time) = (part(0), part(4));
            if time < self.peer_time {
                return None;
            }
            if time > self.peer_time {
                self.peer_time = time;
                self.window = Window::new(false);
            }
            if !self.window.take(id) {
                return None;
            }
        }
        Some(opened)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_reads_back() {
        let key = StaticKey::generate();
        let text = key.text();
        assert_eq!(text.lines().count(), 18);
        assert_eq!(StaticKey::parse(&format!("#\n# 2048 bit OpenVPN static key\n#\n{text}")).expect("a key").0, key.0);
        assert!(StaticKey::parse("nothing").is_none());
    }

    #[test]
    fn packets_open_on_the_other_side_once() {
        for kind in [Kind::Auth(Digest::Sha1), Kind::Auth(Digest::Sha512), Kind::Crypt] {
            let key = StaticKey::generate();
            let mut server = Wrap::new(kind, Some(key.clone()), true);
            let mut client = Wrap::new(kind, Some(key), false);
            let packet = server.seal(0x40, b"12345678", b"hello");
            assert_eq!(packet.len(), 9 + 5 + server.overhead());
            assert!(server.open(&packet, true).is_none(), "each direction has a key of its own");
            assert_eq!(packet[..9], *b"\x4012345678");
            assert_eq!(client.open(&packet, true).expect("a genuine packet"), b"hello");
            assert!(client.open(&packet, true).is_none(), "it came already");
            for at in 0..packet.len() {
                let mut broken = packet.clone();
                broken[at] ^= 4;
                assert!(client.open(&broken, false).is_none(), "byte {at} was changed");
            }
        }
    }

    #[test]
    fn a_client_brings_its_own_key() {
        let server = WrapKey::generate();
        let (key, text) = server.client();
        let (read, wrapped) = WrapKey::read_client(&text).expect("a key");
        assert_eq!(read.0, key.0);
        let packet = [&b"some packet"[..], &wrapped].concat();
        let (opened, at) = server.open(&packet).expect("our key");
        assert_eq!((opened.0, at), (key.0, 11));
        assert!(WrapKey::generate().open(&packet).is_none());
        assert!(server.open(b"").is_none() && server.open(&[0, 0]).is_none() && server.open(&[255, 255]).is_none());
    }
}
