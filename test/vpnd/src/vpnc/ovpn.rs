// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The OpenVPN side of vpnc, for what needs a TCP of its own and speed. It shares the server's
//! keys, wraps and numbers, so it says nothing about whether those are right: ovpn_client.py
//! and OpenVPN itself do. It does not look at the server's certificate either.

#[path = "../ovpn/control.rs"]
#[allow(dead_code)]
mod control;
#[path = "../ovpn/keys.rs"]
#[allow(dead_code)]
mod keys;
#[path = "../ovpn/wrap.rs"]
#[allow(dead_code)]
mod wrap;

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};

use crate::Tunnel;
use crate::util::{random, unb64};
use control::{ACK, CONTROL, DATA_V1, DATA_V2, Parsed, RESET_CLIENT, RESET_SERVER, Reliable, SOFT_RESET, Sid};
use keys::{Cipher, ClientSecret, DataKey, Digest, Window};
use wrap::{Kind, StaticKey, Wrap};

/// What an .ovpn file says, as far as this client cares.
pub struct Profile {
    options: HashMap<String, Vec<String>>,
    blocks: HashMap<String, String>,
}

impl Profile {
    pub fn read(path: &str) -> Profile {
        let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let (mut options, mut blocks) = (HashMap::new(), HashMap::<String, String>::new());
        let mut inside: Option<String> = None;
        for line in text.lines() {
            match &inside {
                Some(name) if line == format!("</{name}>") => inside = None,
                Some(name) => *blocks.entry(name.clone()).or_default() += &format!("{line}\n"),
                None if line.starts_with('<') => inside = Some(line.trim_matches(['<', '>']).to_string()),
                None if line.starts_with(['#', ';']) => {}
                None => {
                    let mut words = line.split_whitespace().map(String::from);
                    if let Some(name) = words.next() {
                        options.insert(name, words.collect());
                    }
                }
            }
        }
        Profile { options, blocks }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name)?.first().map(String::as_str)
    }

    pub fn server(&self) -> SocketAddr {
        self.options["remote"].join(":").parse().expect("an address and a port")
    }

    pub fn stream(&self) -> bool {
        self.get("proto").is_some_and(|proto| proto.starts_with("tcp"))
    }

    fn der(&self, name: &str) -> Option<Vec<u8>> {
        let body: String = self.blocks.get(name)?.lines().filter(|line| !line.starts_with('-')).collect();
        unb64(&body)
    }
}

/// Shows the client's certificate whatever it is, and takes the server's.
#[derive(Debug)]
struct Blind(Option<Arc<CertifiedKey>>);

impl rustls::client::ResolvesClientCert for Blind {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.clone()
    }
    fn has_certs(&self) -> bool {
        self.0.is_some()
    }
}

impl ServerCertVerifier for Blind {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PSS_SHA512, SignatureScheme::RSA_PKCS1_SHA256]
    }
}

#[derive(PartialEq)]
enum Stage {
    Tls,
    Keys,
    Done,
}

struct State {
    id: u8,
    rel: Reliable,
    tls: ClientConnection,
    secret: ClientSecret,
    input: Vec<u8>,
    stage: Stage,
}

pub struct OvpnTunnel {
    config: Arc<ClientConfig>,
    sid: Sid,
    peer_sid: Sid,
    wrap: Wrap,
    state: State,
    user: Option<(String, String)>,
    ciphers: String,
    cipher: Cipher,
    digest: Digest,
    /// The keys of the first exchange wait for what is pushed; those after it do not.
    material: Option<keys::Material>,
    head: Vec<u8>,
    tx: Option<(DataKey, u32)>,
    rx: [Option<(DataKey, Window)>; 8],
    own: Vec<IpAddr>,
    said: Vec<String>,
    handshakes: u64,
    asked: u64,
    twice: u64,
    broken: u64,
}

impl OvpnTunnel {
    pub fn new(profile: &Profile, user: Option<(String, String)>) -> OvpnTunnel {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let shown = profile.der("cert").zip(profile.der("key")).map(|(cert, key)| {
            let key = PrivateKeyDer::Pkcs1(key.into());
            Arc::new(CertifiedKey::new(vec![cert.into()], rustls::crypto::ring::sign::any_supported_type(&key).expect("a key")))
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Blind(None)))
            .with_client_cert_resolver(Arc::new(Blind(shown)));
        let config = Arc::new(config);
        let digest = Digest::parse(profile.get("auth").unwrap_or("SHA1")).expect("a digest");
        let block = |name: &str| profile.blocks.get(name).and_then(|text| StaticKey::parse(text));
        let wrap = match (block("tls-auth"), block("tls-crypt")) {
            (Some(key), _) => Wrap::new(Kind::Auth(digest), Some(key), false),
            (_, Some(key)) => Wrap::new(Kind::Crypt, Some(key), false),
            _ => Wrap::new(Kind::Plain, None, false),
        };
        let ciphers = profile.get("data-ciphers").or(profile.get("cipher")).expect("a cipher").to_string();
        let cipher = Cipher::parse(profile.get("cipher").unwrap_or(ciphers.split(':').next().expect("one"))).expect("a cipher");
        OvpnTunnel {
            sid: random(),
            peer_sid: [0; 8],
            wrap,
            state: State::new(&config, 0),
            config,
            user,
            ciphers,
            cipher,
            digest,
            material: None,
            head: vec![DATA_V1 << 3],
            tx: None,
            rx: std::array::from_fn(|_| None),
            own: Vec::new(),
            said: Vec::new(),
            handshakes: 0,
            asked: 0,
            twice: 0,
            broken: 0,
        }
    }

    fn renew(&mut self, id: u8) {
        self.state = State::new(&self.config, id);
        self.state.rel.send(SOFT_RESET, Vec::new());
    }

    fn flush(&mut self, outer: &mut Vec<Vec<u8>>) {
        for (op, acks, id, payload) in self.state.rel.due(Instant::now()) {
            let rest = Parsed::write(&acks, &self.peer_sid, id, &payload);
            outer.push(self.wrap.seal(op << 3 | self.state.id, &self.sid, &rest));
        }
    }

    fn control(&mut self, packet: &[u8], outer: &mut Vec<Vec<u8>>) {
        let (op, id) = (packet[0] >> 3, packet[0] & 7);
        let Some(parsed) = self.wrap.open(packet, true).and_then(|opened| Parsed::read(op, &opened)) else {
            self.broken += 1;
            return;
        };
        if op == RESET_SERVER {
            self.peer_sid = packet[1..9].try_into().expect("eight bytes");
        }
        if op == SOFT_RESET && id != self.state.id && self.state.stage == Stage::Done {
            self.asked += 1;
            self.renew(id);
        }
        if id != self.state.id {
            return;
        }
        self.state.rel.acked(&parsed.acks, Instant::now());
        if let Some(number) = parsed.id {
            self.state.rel.arrived(number, op, parsed.payload);
        }
        while let Some((op, payload)) = self.state.rel.next() {
            let mut data = &payload[..];
            while op == CONTROL && !data.is_empty() {
                self.state.tls.read_tls(&mut data).expect("room");
                self.state.tls.process_new_packets().unwrap_or_else(|error| panic!("TLS: {error}"));
                let _ = self.state.tls.reader().read_to_end(&mut self.state.input);
            }
        }
        self.talk();
        self.flush(outer);
    }

    /// Lets TLS and what goes through it get on.
    fn talk(&mut self) {
        if self.state.stage == Stage::Tls && !self.state.tls.is_handshaking() {
            self.state.stage = Stage::Keys;
            let text = |text: &str| [&(text.len() as u16 + 1).to_be_bytes()[..], text.as_bytes(), &[0]].concat();
            let secret = &self.state.secret;
            let mut first = vec![0, 0, 0, 0, 2];
            first.extend([&secret.pre_master[..], &secret.random1, &secret.random2].concat());
            first.extend(text(&format!("V4,dev-type tun,link-mtu 1551,tun-mtu 1500,proto UDPv4,cipher {},auth {},keysize 128,key-method 2,tls-client", self.cipher.name(), self.digest.name())));
            let (name, word) = self.user.clone().unwrap_or_default();
            first.extend([text(&name), text(&word)].concat());
            first.extend(text(&format!("IV_VER=2.6.12\nIV_PLAT=vpnc\nIV_NCP=2\nIV_CIPHERS={}\nIV_PROTO=10\n", self.ciphers)));
            self.state.tls.writer().write_all(&first).expect("room");
        }
        if self.state.stage == Stage::Keys && self.state.input.len() >= 71 {
            let input = std::mem::take(&mut self.state.input);
            let (random1, random2) = (input[5..37].try_into().expect("32"), input[37..69].try_into().expect("32"));
            let old = keys::derive(&self.state.secret, random1, random2, &self.sid, &self.peer_sid);
            self.state.stage = Stage::Done;
            self.handshakes += 1;
            if self.said.is_empty() {
                self.material = Some(old);
                self.state.tls.writer().write_all(b"PUSH_REQUEST\0").expect("room");
            } else {
                self.install(old);
            }
        }
        while self.state.stage == Stage::Done
            && let Some(end) = self.state.input.iter().position(|byte| *byte == 0)
        {
            let message = String::from_utf8_lossy(&self.state.input[..end]).into_owned();
            self.state.input.drain(..=end);
            self.said.push(message.clone());
            if message.starts_with("PUSH_REPLY") {
                self.pushed(&message);
            }
        }
        let mut bytes = Vec::new();
        while self.state.tls.wants_write() {
            self.state.tls.write_tls(&mut bytes).expect("a vector takes all");
        }
        bytes.chunks(1100).for_each(|piece| self.state.rel.send(CONTROL, piece.to_vec()));
    }

    fn pushed(&mut self, message: &str) {
        for option in message.split(',') {
            let words: Vec<&str> = option.split(' ').collect();
            match words[..] {
                ["cipher", name] => self.cipher = Cipher::parse(name).expect("a cipher"),
                ["peer-id", id] => self.head = (u32::from(DATA_V2 << 3) << 24 | id.parse::<u32>().expect("a number")).to_be_bytes().to_vec(),
                ["ifconfig", own, _] => self.own.push(own.parse().expect("an address")),
                // The one that Riseup gives to all leads nowhere.
                ["ifconfig-ipv6", own, _] if !own.contains(":dead:") => self.own.push(own.split('/').next().expect("one").parse().expect("an address")),
                _ => {}
            }
        }
        if let Some(material) = self.material.take() {
            self.install(material);
        }
    }

    fn install(&mut self, prf: keys::Material) {
        let ekm = self.said.iter().any(|text| text.contains("tls-ekm"));
        let material = if ekm { self.state.tls.export_keying_material([0; 256], b"EXPORTER-OpenVPN-datakeys", None).expect("after the handshake") } else { prf };
        let id = self.state.id;
        for old in 0..8 {
            if old != id && old != self.head[0] & 7 {
                self.rx[usize::from(old)] = None;
            }
        }
        self.head[0] = self.head[0] & 0xf8 | id;
        self.rx[usize::from(id)] = Some((DataKey::new(self.cipher, self.digest, &material, true), Window::new(false)));
        self.tx = Some((DataKey::new(self.cipher, self.digest, &material, false), 1));
    }
}

impl State {
    fn new(config: &Arc<ClientConfig>, id: u8) -> State {
        let mut tls = ClientConnection::new(config.clone(), "vpnd.test".try_into().expect("a name")).expect("a configuration");
        tls.set_buffer_limit(None);
        let (first, second): ([u8; 32], [u8; 16]) = (random(), random());
        let secret = ClientSecret { pre_master: [&first[..], &second].concat().try_into().expect("48"), random1: random(), random2: random() };
        State { id, rel: Reliable::new(0, true), tls, secret, input: Vec::new(), stage: Stage::Tls }
    }
}

impl Tunnel for OvpnTunnel {
    fn begin(&mut self, outer: &mut Vec<Vec<u8>>) {
        self.state.rel.send(RESET_CLIENT, Vec::new());
        self.flush(outer);
    }

    fn receive(&mut self, packet: &[u8], inner: &mut VecDeque<Vec<u8>>, outer: &mut Vec<Vec<u8>>) {
        let Some(first) = packet.first() else { return };
        match first >> 3 {
            op @ (DATA_V1 | DATA_V2) => {
                let Some((key, window)) = &mut self.rx[usize::from(first & 7)] else {
                    self.broken += 1;
                    return;
                };
                let mut buffer = vec![0u8; packet.len()];
                let Some((id, data)) = key.open(packet, if op == DATA_V2 { 4 } else { 1 }, &mut buffer) else {
                    self.broken += 1;
                    return;
                };
                if !window.take(id) {
                    self.twice += 1;
                } else if data.len() >= 20 && data[0] >> 4 != 2 {
                    inner.push_back(data.to_vec());
                }
            }
            SOFT_RESET | CONTROL | ACK | RESET_SERVER => self.control(packet, outer),
            _ => self.broken += 1,
        }
    }

    fn send(&mut self, packet: &[u8], outer: &mut Vec<Vec<u8>>) {
        if let Some((key, next)) = &mut self.tx {
            let mut sealed = Vec::with_capacity(packet.len() + 80);
            key.seal(&self.head, *next, packet, &mut sealed);
            *next += 1;
            outer.push(sealed);
        }
    }

    fn tick(&mut self, outer: &mut Vec<Vec<u8>>) {
        self.flush(outer);
    }

    fn own(&self) -> &[IpAddr] {
        if self.tx.is_some() { &self.own } else { &[] }
    }

    fn command(&mut self, word: &str, outer: &mut Vec<Vec<u8>>) -> Value {
        match word {
            "handshake" if self.state.stage == Stage::Done => self.renew(if self.state.id == 7 { 1 } else { self.state.id + 1 }),
            _ => return json!({"error": "handshake is all there is, once the tunnel is up"}),
        }
        self.flush(outer);
        json!({})
    }

    fn seen(&self) -> Value {
        json!({"up": self.tx.is_some(), "handshakes": self.handshakes, "asked": self.asked, "twice": self.twice, "broken": self.broken, "said": self.said})
    }
}
