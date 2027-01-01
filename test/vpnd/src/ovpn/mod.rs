// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! An OpenVPN server, written from the documentation and the source of OpenVPN 2.6: the frame of
//! packets, the control channel with TLS in it, key method 2, what a server pushes, the data
//! channel, pings, new keys from either side, and the ways to say goodbye.

mod control;
mod keys;
pub mod start;
mod wrap;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use ring::hmac;
use rustls::ServerConnection;
use serde_json::{Value, json};

use crate::facts::Facts;
use crate::inner::{In, Inner};
use crate::outer::{Out, Via};
use crate::pki::{LOOKS, Shown};
use crate::server::Vpn;
use crate::util::{self, Head, Net, lock, random, seconds, with_buffer};
use control::{ACK, CONTROL, CONTROL_WKC, DATA_V1, DATA_V2, Parsed, RESET_CLIENT, RESET_CLIENT_V3, RESET_SERVER, Reliable, SOFT_RESET, Sid};
use keys::{Cipher, ClientSecret, DataKey, Digest, Window};
use wrap::{Kind, StaticKey, Wrap, WrapKey};

/// How the keys of the data channel come about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Derivation {
    /// The function of TLS 1.0, as ever.
    Prf,
    /// The exporter of TLS if the client can, pushed as 2.5 does.
    Ekm,
    /// The same, pushed with the other protocol flags as 2.6 does.
    Flags,
}

/// What is around the packets inside the data channel, from the days of compression.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Comp {
    None,
    /// `comp-lzo no`: a byte before each packet.
    Lzo,
    /// `compress`: a byte instead of the first one, which goes to the end.
    Stub,
    /// `compress stub-v2`: nothing, unless the packet looks as if there were something.
    StubV2,
}

pub enum Guard {
    None,
    Auth(StaticKey),
    Crypt(StaticKey),
    CryptV2(WrapKey),
}

pub struct Config {
    pub guard: Guard,
    pub digest: Digest,
    /// Data ciphers to choose from with the client, the best first; none: no negotiation.
    pub ciphers: Vec<Cipher>,
    /// For clients that do not negotiate.
    pub fallback: Cipher,
    pub derivation: Derivation,
    /// Data packets carry the number of the client.
    pub peer_ids: bool,
    pub users: Vec<(String, String)>,
    /// Clients that have shown a password get a token to use from then on.
    pub token: bool,
    pub comp: Comp,
    pub net: Net,
    pub net6: Option<Net>,
    /// Clients get two addresses, theirs and one for the other end, instead of a network.
    pub pairs: bool,
    /// An IPv6 address that is pushed to everybody and leads nowhere.
    pub dead6: Option<String>,
    /// What everybody is pushed, before the addresses.
    pub push: Vec<String>,
    pub ping: u64,
    pub ping_restart: u64,
    pub renew: Option<Duration>,
    pub hand_window: Duration,
    /// How long the server goes on sending with the old key after new ones were made.
    pub key_switch: Duration,
    /// Segments inside are made to fit into outer packets of this size.
    pub mssfix: usize,
    /// Every session gets an address that nobody has had.
    pub fresh: bool,
    pub most: usize,
    /// Acknowledgements are repeated, as 2.6 does.
    pub repeat_acks: bool,
    pub tls: Arc<rustls::ServerConfig>,
    pub shown: Arc<Shown>,
}

const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];
const OCC: [u8; 16] = [0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c];
const OCC_EXIT: u8 = 6;

/// How many bytes of TLS go into a control packet: 2.6 keeps the whole packet below 1250.
const CONTROL_MTU: usize = 1250;

// What clients say they can, in IV_PROTO.
const CAN_DATA_V2: u32 = 1 << 1;
const ASKS_FOR_PUSH: u32 = 1 << 2;
const CAN_EKM: u32 = 1 << 3;
const CAN_CC_EXIT: u32 = 1 << 7;
const CAN_DYN_TLS_CRYPT: u32 = 1 << 9;

type Way = (SocketAddr, SocketAddr, u64);

struct Session {
    number: u64,
    peer_id: u32,
    sid: Sid,
    peer_sid: Sid,
    via: Mutex<Via>,
    control: Mutex<Control>,
    tx: Mutex<Tx>,
    rx: Mutex<[Option<RxKey>; 8]>,
    place: Mutex<Option<Place>>,
    up: AtomicBool,
    gone: AtomicBool,
    since: AtomicU64,
    /// Milliseconds since the program began.
    last_in: AtomicU64,
    last_out: AtomicU64,
    renewed: AtomicU64,
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    pings_in: AtomicU64,
    pings_out: AtomicU64,
}

/// The addresses of a client in the tunnel.
#[derive(Clone)]
struct Place {
    host: u32,
    v4: IpAddr,
    other: IpAddr,
    v6: Option<IpAddr>,
    /// The largest segment size that fits.
    segment: u16,
}

impl Place {
    /// Makes both ends of a connection send segments that fit.
    fn clamp(&self, packet: &mut [u8], head: &Head) {
        if self.segment > 0 && util::is_syn(packet, head) {
            util::clamp_mss(packet, self.segment - if head.src.is_ipv6() { 20 } else { 0 });
        }
    }
}

#[derive(Default)]
struct Tx {
    now: Option<TxKey>,
    /// The key that takes over, and when: not known until the client has it too.
    then: Option<(TxKey, Option<Instant>)>,
    space: Vec<u8>,
}

impl Tx {
    fn turn(&mut self, now: Instant) {
        if self.then.as_ref().is_some_and(|(_, at)| at.is_some_and(|at| at <= now)) {
            self.now = self.then.take().map(|(key, _)| key);
        }
    }
}

struct TxKey {
    head: Vec<u8>,
    key: DataKey,
    next: u32,
}

struct RxKey {
    key: DataKey,
    window: Window,
}

/// The control channel of one key.
struct KeyState {
    id: u8,
    rel: Reliable,
    tls: ServerConnection,
    input: Vec<u8>,
    begun: Instant,
    done: bool,
    /// The client has said that it got the server's part of the keys.
    agreed: bool,
    broken: bool,
}

struct Control {
    wrap: Wrap,
    /// Protects the control channel of later keys, if the client can do that.
    later: Option<Wrap>,
    original: Option<StaticKey>,
    state: KeyState,
    cipher: Cipher,
    ekm: bool,
    can: u32,
    info: BTreeMap<String, String>,
    options: String,
    user: String,
    token: Option<String>,
    who: String,
    tls: String,
    suite: String,
    /// Why the client is not let in.
    deny: Option<String>,
    asked: bool,
    pushed: bool,
    renew_at: Option<Instant>,
    ends: Option<(Instant, &'static str)>,
}

#[derive(Default)]
struct Tables {
    by_sid: HashMap<Sid, Arc<Session>>,
    by_peer: HashMap<u32, Arc<Session>>,
    by_way: HashMap<Way, Arc<Session>>,
    by_ip: HashMap<IpAddr, Arc<Session>>,
}

pub struct Ovpn {
    config: Config,
    facts: Arc<Facts>,
    inner: Arc<Inner>,
    /// Makes session ids that the server knows again without having kept them.
    secret: Mutex<hmac::Key>,
    tables: RwLock<Tables>,
    /// Hosts in use, and the next that nobody has had.
    pool: Mutex<(HashMap<u32, u64>, u32)>,
    /// More to push, and what is not to be pushed.
    more: Mutex<(Vec<String>, Vec<String>)>,
    /// What AUTH_FAILED says to everybody.
    deny: Mutex<Option<String>>,
    refuse: AtomicBool,
    first_only: AtomicBool,
    fresh: AtomicBool,
    number: AtomicU64,
}

fn way(via: &Via) -> Way {
    match via {
        Via::Udp { peer, local, .. } => (*peer, *local, 0),
        Via::Tcp(stream) => (stream.peer, stream.local, stream.number),
    }
}

fn millis() -> u64 {
    (seconds() * 1000.0) as u64
}

fn text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// A string of key method 2: its length, with the zero at its end, and itself.
fn string(rest: &mut &[u8]) -> Option<String> {
    let (len, more) = rest.split_at_checked(2)?;
    let (data, more) = more.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]])))?;
    *rest = more;
    Some(text(data.strip_suffix(&[0]).unwrap_or(data)))
}

impl Ovpn {
    pub fn new(config: Config, facts: Arc<Facts>, inner: Arc<Inner>) -> Arc<Ovpn> {
        let fresh = AtomicBool::new(config.fresh);
        Arc::new(Ovpn {
            config,
            facts,
            inner,
            secret: Mutex::new(new_secret()),
            tables: RwLock::default(),
            pool: Mutex::new((HashMap::new(), 0)),
            more: Mutex::default(),
            deny: Mutex::new(None),
            refuse: AtomicBool::new(false),
            first_only: AtomicBool::new(false),
            fresh,
            number: AtomicU64::new(0),
        })
    }

    fn tables(&self) -> std::sync::RwLockReadGuard<'_, Tables> {
        self.tables.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn tables_mut(&self) -> std::sync::RwLockWriteGuard<'_, Tables> {
        self.tables.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn bad(&self) {
        self.facts.bad_packets.fetch_add(1, Ordering::Relaxed);
    }

    // The control channel.

    /// The session id this server answers a client with: the same for the same client for a
    /// while, so that nothing has to be remembered before the client has shown its address.
    fn own_sid(&self, via: &Via, peer: &Sid, ago: u64) -> Sid {
        let slot = (seconds() as u64 / 30 + 1).saturating_sub(ago);
        let what = format!("{slot} {via}");
        let sum = hmac::sign(&lock(&self.secret), &[what.as_bytes(), peer].concat());
        sum.as_ref()[..8].try_into().expect("eight bytes")
    }

    fn guard(&self) -> (Kind, Option<StaticKey>) {
        match &self.config.guard {
            Guard::None | Guard::CryptV2(_) => (Kind::Plain, None),
            Guard::Auth(key) => (Kind::Auth(self.config.digest), Some(key.clone())),
            Guard::Crypt(key) => (Kind::Crypt, Some(key.clone())),
        }
    }

    fn controlled(&self, via: &Via, packet: &[u8], out: &mut Out) {
        let Some(sid) = packet.get(1..9).and_then(|sid| Sid::try_from(sid).ok()) else { return self.bad() };
        let session = self.tables().by_sid.get(&sid).cloned();
        let op = packet[0] >> 3;
        let resets = matches!(op, RESET_CLIENT | RESET_CLIENT_V3);
        if let Some(session) = session {
            // Another address with the same session id would be a guess, or a client that has
            // moved: the data channel is what tells the server of that.
            if *lock(&session.via) == *via {
                if !self.first_only.load(Ordering::Relaxed) {
                    self.take_control(&session, packet, out);
                }
                return;
            }
        }
        // Nobody we know. With tls-crypt-v2 the key for the packet comes at its end.
        let mut packet = packet;
        let (kind, key) = match &self.config.guard {
            Guard::CryptV2(server) if matches!(op, RESET_CLIENT_V3 | CONTROL_WKC) => match server.open(packet) {
                Some((key, end)) => {
                    packet = &packet[..end];
                    (Kind::Crypt, Some(key))
                }
                None => return self.bad(),
            },
            Guard::CryptV2(_) => return self.bad(),
            _ => self.guard(),
        };
        // Which number the packet has in the eyes of its protection says what the client can.
        let early = op == RESET_CLIENT_V3 && packet.get(9) == Some(&0x0f);
        let mut wrap = Wrap::new(kind, key.clone(), true);
        let Some(opened) = wrap.open(packet, false) else { return self.bad() };
        let Some(parsed) = Parsed::read(op, &opened) else { return self.bad() };
        if resets {
            if op == RESET_CLIENT_V3 && !matches!(self.config.guard, Guard::CryptV2(_)) || packet[0] & 7 != 0 || parsed.id != Some(0) {
                return self.bad();
            }
            if self.refuse.load(Ordering::Relaxed) || self.tables().by_sid.len() >= self.config.most {
                self.facts.refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let own = self.own_sid(via, &sid, 0);
            // Over UDP the answer is all there is until the client comes back with it.
            let forgets = !via.is_stream() && (op == RESET_CLIENT || early);
            if forgets || self.first_only.load(Ordering::Relaxed) {
                let flags: &[u8] = if early { &[0, 1, 0, 2, 0, 1] } else { &[] };
                let rest = Parsed::write(&[0], &sid, Some(0), flags);
                out.send(via, &wrap.seal(RESET_SERVER << 3, &own, &rest));
                return;
            }
            let session = self.create(via, own, sid, wrap, key, 0);
            lock(&session.control).state.rel.send(RESET_SERVER, Vec::new());
            self.take_parsed(&session, op, 0, parsed, out);
            return;
        }
        if self.first_only.load(Ordering::Relaxed) {
            return;
        }
        // The first packet after the stateless answer brings the id this server has given.
        let known = |own: &Sid| (0..3).any(|ago| *own == self.own_sid(via, &sid, ago));
        match parsed.to {
            Some(own) if matches!(op, ACK | CONTROL | CONTROL_WKC) && packet[0] & 7 == 0 && !via.is_stream() && parsed.acks.contains(&0) && known(&own) => {
                let session = self.create(via, own, sid, wrap.from(2), key, 1);
                self.take_parsed(&session, op, 0, parsed, out);
            }
            _ => self.bad(),
        }
    }

    fn create(&self, via: &Via, sid: Sid, peer_sid: Sid, wrap: Wrap, original: Option<StaticKey>, start: u32) -> Arc<Session> {
        let number = self.number.fetch_add(1, Ordering::Relaxed) + 1;
        let mut tables = self.tables_mut();
        let peer_id = (0..).find(|id| !tables.by_peer.contains_key(id)).expect("fewer than all");
        let zero = || AtomicU64::new(0);
        let session = Arc::new(Session {
            number,
            peer_id,
            sid,
            peer_sid,
            via: Mutex::new(via.clone()),
            control: Mutex::new(Control {
                wrap,
                later: None,
                original,
                state: self.key_state(0, start),
                cipher: self.config.fallback,
                ekm: false,
                can: 0,
                info: BTreeMap::new(),
                options: String::new(),
                user: String::new(),
                token: None,
                who: String::new(),
                tls: String::new(),
                suite: String::new(),
                deny: None,
                asked: false,
                pushed: false,
                renew_at: None,
                ends: None,
            }),
            tx: Mutex::default(),
            rx: Mutex::default(),
            place: Mutex::new(None),
            up: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            since: zero(),
            last_in: AtomicU64::new(millis()),
            last_out: AtomicU64::new(millis()),
            renewed: zero(),
            packets_in: zero(),
            bytes_in: zero(),
            packets_out: zero(),
            bytes_out: zero(),
            pings_in: zero(),
            pings_out: zero(),
        });
        tables.by_sid.insert(peer_sid, session.clone());
        tables.by_peer.insert(peer_id, session.clone());
        tables.by_way.insert(way(via), session.clone());
        session
    }

    fn key_state(&self, id: u8, start: u32) -> KeyState {
        let mut tls = ServerConnection::new(self.config.tls.clone()).expect("the configuration has been used before");
        tls.set_buffer_limit(None);
        KeyState { id, rel: Reliable::new(start, self.config.repeat_acks), tls, input: Vec::new(), begun: Instant::now(), done: false, agreed: false, broken: false }
    }

    /// Ends a session. The client hears nothing of it, unless over TCP.
    fn remove(&self, session: &Arc<Session>, why: &str) {
        if session.gone.swap(true, Ordering::Relaxed) {
            return;
        }
        let same = |other: &Arc<Session>| Arc::ptr_eq(other, session);
        let mut tables = self.tables_mut();
        tables.by_sid.retain(|_, other| !same(other));
        tables.by_peer.retain(|_, other| !same(other));
        tables.by_way.retain(|_, other| !same(other));
        tables.by_ip.retain(|_, other| !same(other));
        drop(tables);
        let place = lock(&session.place).take();
        if let Some(place) = place {
            lock(&self.pool).0.remove(&place.host);
            self.inner.cut(Some(place.v4));
            if let Some(v6) = place.v6 {
                self.inner.cut(Some(v6));
            }
        }
        lock(&session.via).close();
        self.facts.event("ended", json!({"client": session.number, "why": why}));
    }

    fn take_control(&self, session: &Arc<Session>, packet: &[u8], out: &mut Out) {
        let (op, key_id) = (packet[0] >> 3, packet[0] & 7);
        let opened = {
            let mut control = lock(&session.control);
            let control = &mut *control;
            // A wrapped key that comes once more is of no interest any more.
            let mut packet = packet;
            if matches!(op, RESET_CLIENT_V3 | CONTROL_WKC)
                && let Guard::CryptV2(server) = &self.config.guard
            {
                match server.open(packet) {
                    Some((_, end)) => packet = &packet[..end],
                    None => return self.bad(),
                }
            }
            let wrap = if key_id > 0 { control.later.as_mut().unwrap_or(&mut control.wrap) } else { &mut control.wrap };
            wrap.open(packet, true)
        };
        match opened.and_then(|opened| Parsed::read(op, &opened)) {
            Some(parsed) => self.take_parsed(session, op, key_id, parsed, out),
            None => self.bad(),
        }
    }

    fn take_parsed(&self, session: &Arc<Session>, op: u8, key_id: u8, parsed: Parsed, out: &mut Out) {
        let now = Instant::now();
        session.last_in.store(millis(), Ordering::Relaxed);
        let mut control = lock(&session.control);
        let control = &mut *control;
        if key_id != control.state.id {
            // A late word about the key before this one.
            if op == ACK {
                return;
            }
            // Only a request for new keys may bring another number, and only the next one.
            if op != SOFT_RESET || !control.state.done || key_id != next_key(control.state.id) {
                return self.bad();
            }
            self.begin_renewal(control);
        }
        if parsed.to.is_some_and(|to| to != session.sid) {
            return self.bad();
        }
        control.state.rel.acked(&parsed.acks, now);
        if control.state.done && !control.state.agreed && control.state.rel.idle() {
            control.state.agreed = true;
            let mut tx = lock(&session.tx);
            if let Some((_, at)) = &mut tx.then {
                *at = Some(now + self.config.key_switch);
            }
            tx.turn(now);
        }
        if let Some(id) = parsed.id
            && !control.state.rel.arrived(id, op, parsed.payload)
        {
            self.bad();
        }
        self.drive(session, control);
        self.flush(session, control, now, out);
    }

    fn begin_renewal(&self, control: &mut Control) {
        control.state = self.key_state(next_key(control.state.id), 0);
        control.state.rel.send(SOFT_RESET, Vec::new());
    }

    /// Takes what has come in order through TLS, does what it says, and lets TLS answer.
    fn drive(&self, session: &Arc<Session>, control: &mut Control) {
        while let Some((op, payload)) = control.state.rel.next() {
            if !matches!(op, CONTROL | CONTROL_WKC) || control.state.broken {
                continue;
            }
            let mut data = &payload[..];
            while !data.is_empty() {
                let took = control.state.tls.read_tls(&mut data).unwrap_or(0);
                let state = match control.state.tls.process_new_packets() {
                    Ok(state) => state,
                    Err(error) => {
                        control.state.broken = true;
                        control.ends = Some((Instant::now() + Duration::from_secs(5), "tls failed"));
                        self.facts.event("tls_failed", json!({"client": session.number, "error": error.to_string()}));
                        break;
                    }
                };
                if state.plaintext_bytes_to_read() > 0 {
                    let mut plain = vec![0; state.plaintext_bytes_to_read()];
                    let got = control.state.tls.reader().read(&mut plain).unwrap_or(0);
                    control.state.input.extend_from_slice(&plain[..got]);
                }
                if took == 0 {
                    break;
                }
            }
        }
        if !control.state.done && !control.state.broken && !control.state.input.is_empty() {
            self.key_exchange(session, control);
        }
        if control.state.done {
            while let Some(end) = control.state.input.iter().position(|byte| *byte == 0) {
                let message = text(&control.state.input[..end]);
                control.state.input.drain(..=end);
                self.message(session, control, &message);
            }
        }
        let mut bytes = Vec::new();
        while control.state.tls.wants_write() {
            if control.state.tls.write_tls(&mut bytes).unwrap_or(0) == 0 {
                break;
            }
        }
        // First byte, session id, four acknowledgements with theirs, number, IP and UDP.
        let size = CONTROL_MTU - (1 + 8 + 1 + 16 + 8 + 4 + 28) - control.wrap.overhead().max(control.later.as_ref().map_or(0, Wrap::overhead));
        for piece in bytes.chunks(size) {
            control.state.rel.send(CONTROL, piece.to_vec());
        }
    }

    fn flush(&self, session: &Session, control: &mut Control, now: Instant, out: &mut Out) {
        let packets = control.state.rel.due(now);
        if packets.is_empty() {
            return;
        }
        let via = lock(&session.via).clone();
        let id = control.state.id;
        let wrap = if id > 0 { control.later.as_mut().unwrap_or(&mut control.wrap) } else { &mut control.wrap };
        for (op, acks, number, payload) in packets {
            let rest = Parsed::write(&acks, &session.peer_sid, number, &payload);
            out.send(&via, &wrap.seal(op << 3 | id, &session.sid, &rest));
        }
    }

    /// Key method 2: the client has said its part, and gets the server's.
    fn key_exchange(&self, session: &Arc<Session>, control: &mut Control) {
        let input = std::mem::take(&mut control.state.input);
        let fields = || {
            let (zero, rest) = input.split_at_checked(4)?;
            let (method, rest) = rest.split_first()?;
            if zero != [0; 4] || *method & 0x0f != 2 {
                return None;
            }
            let (pre_master, rest) = rest.split_at_checked(48)?;
            let (random1, rest) = rest.split_at_checked(32)?;
            let (random2, mut rest) = rest.split_at_checked(32)?;
            let secret = ClientSecret { pre_master: pre_master.try_into().ok()?, random1: random1.try_into().ok()?, random2: random2.try_into().ok()? };
            let options = string(&mut rest)?;
            let user = string(&mut rest).unwrap_or_default();
            let password = string(&mut rest).unwrap_or_default();
            let info = string(&mut rest).unwrap_or_default();
            Some((secret, options, user, password, info, rest.to_vec()))
        };
        let Some((secret, options, user, password, info, rest)) = fields() else {
            control.state.broken = true;
            control.ends = Some((Instant::now() + Duration::from_secs(5), "key exchange not understood"));
            self.facts.event("key_exchange_failed", json!({"client": session.number, "bytes": input.len()}));
            return;
        };
        control.state.input = rest;
        let first = !session.up.load(Ordering::Relaxed);
        control.options = options;
        control.info = info.lines().filter_map(|line| line.split_once('=')).map(|(name, value)| (name.to_string(), value.to_string())).collect();
        control.can = control.info.get("IV_PROTO").and_then(|text| text.parse().ok()).unwrap_or(0);
        let tls = &control.state.tls;
        control.tls = match tls.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".into(),
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".into(),
            other => format!("{other:?}"),
        };
        control.suite = tls.negotiated_cipher_suite().and_then(|suite| suite.suite().as_str()).unwrap_or("?").to_string();
        control.who = tls.peer_certificates().and_then(|certs| crate::pki::common_name(certs.first()?)).unwrap_or_default();

        // Who is it, and may they come in?
        let config = &self.config;
        control.deny = lock(&self.deny).clone();
        if !config.users.is_empty() {
            let known = config.users.iter().any(|(name, word)| *name == user && *word == password);
            let token = control.token.as_ref().is_some_and(|token| *token == password);
            if !known && !token {
                control.deny.get_or_insert_default();
            }
            if known && config.token && control.token.is_none() {
                control.token = Some(format!("SESS_ID_AT_{}", util::b64(&random::<48>())));
            }
        }
        control.user = user;
        if first {
            match self.choose(control) {
                Some(cipher) => control.cipher = cipher,
                None => control.deny = Some("Data channel cipher negotiation failed (no shared cipher)".into()),
            }
            control.ekm = config.derivation != Derivation::Prf && control.can & CAN_EKM != 0;
        }

        // The server's part.
        let (random1, random2) = (random::<32>(), random::<32>());
        let mut answer = vec![0, 0, 0, 0, 2];
        answer.extend_from_slice(&random1);
        answer.extend_from_slice(&random2);
        let ours = self.own_options(session, control.cipher);
        answer.extend_from_slice(&(ours.len() as u16 + 1).to_be_bytes());
        answer.extend_from_slice(ours.as_bytes());
        answer.extend_from_slice(&[0; 7]);
        let _ = control.state.tls.writer().write_all(&answer);

        let material = if control.ekm {
            control.state.tls.export_keying_material([0u8; 256], b"EXPORTER-OpenVPN-datakeys", None).expect("the handshake is over")
        } else {
            keys::derive(&secret, &random1, &random2, &session.peer_sid, &session.sid)
        };
        let key_id = control.state.id;
        let strict = lock(&session.via).is_stream();
        {
            let mut rx = lock(&session.rx);
            // The key before this one stays good for what is still on its way.
            let before = if first { key_id } else { usize::from(key_id).checked_sub(1).filter(|id| *id > 0 || rx[0].is_some()).unwrap_or(7) as u8 };
            for (id, key) in rx.iter_mut().enumerate() {
                if id != usize::from(before) {
                    *key = None;
                }
            }
            rx[usize::from(key_id)] = Some(RxKey { key: DataKey::new(control.cipher, config.digest, &material, false), window: Window::new(strict) });
        }
        let newer = config.peer_ids && control.can & CAN_DATA_V2 != 0;
        let mut head = vec![(if newer { DATA_V2 } else { DATA_V1 }) << 3 | key_id];
        if newer {
            head.extend_from_slice(&session.peer_id.to_be_bytes()[1..]);
        }
        let key = TxKey { head, key: DataKey::new(control.cipher, config.digest, &material, true), next: 1 };
        {
            let mut tx = lock(&session.tx);
            if let Some((waiting, _)) = tx.then.take() {
                tx.now = Some(waiting);
            }
            if first {
                tx.now = Some(key);
            } else {
                tx.then = Some((key, None));
            }
        }
        if first && control.can & CAN_DYN_TLS_CRYPT != 0 && config.derivation == Derivation::Flags {
            let fresh = control.state.tls.export_keying_material([0u8; 256], b"EXPORTER-OpenVPN-dynamic-tls-crypt", None).expect("the handshake is over");
            let key = control.original.as_ref().map_or(StaticKey(fresh), |key| key.xor(&fresh));
            control.later = Some(Wrap::new(Kind::Crypt, Some(key), true));
        }
        control.state.done = true;
        control.renew_at = config.renew.map(|every| Instant::now() + every);
        self.facts.handshakes.fetch_add(1, Ordering::Relaxed);
        if !first {
            self.facts.renegotiations.fetch_add(1, Ordering::Relaxed);
            session.renewed.fetch_add(1, Ordering::Relaxed);
        }
        self.facts.event("handshake", json!({"client": session.number, "key": key_id, "tls": control.tls, "suite": control.suite, "from": lock(&session.via).to_string()}));
        // Newer clients say here already that they want to be pushed to. The servers of VPN Gate
        // do not know of that and wait to be asked.
        if control.can & ASKS_FOR_PUSH != 0 && !config.pairs && !control.asked {
            self.asked(session, control);
        } else if !first && control.deny.is_some() {
            self.refused(session, control);
        }
    }

    fn choose(&self, control: &Control) -> Option<Cipher> {
        let config = &self.config;
        if config.ciphers.is_empty() {
            return Some(config.fallback);
        }
        let both = |list: &str| config.ciphers.iter().copied().find(|cipher| list.split(':').any(|name| Cipher::parse(name) == Some(*cipher)));
        match control.info.get("IV_CIPHERS") {
            Some(list) => both(list),
            // What 2.4 could without a list, and what older ones have in their options.
            None if control.info.get("IV_NCP").is_some_and(|level| level != "0") => both("AES-256-GCM:AES-128-GCM"),
            None => both(control.options.split(',').find_map(|option| option.strip_prefix("cipher ")).unwrap_or_default()).or(Some(config.fallback)),
        }
    }

    fn own_options(&self, session: &Session, cipher: Cipher) -> String {
        let config = &self.config;
        let stream = lock(&session.via).is_stream();
        let digest = if cipher.is_aead() { "[null-digest]" } else { config.digest.name() };
        // What the data channel would add at most, by the reckoning of old versions.
        let more = 1 + usize::from(config.comp != Comp::None) + if cipher.is_aead() { 20 } else { config.digest.len() + 16 + 4 + 16 };
        let mut out = format!("V4,dev-type tun,link-mtu {},tun-mtu 1500,proto {}", 1500 + more, if stream { "TCPv4_SERVER" } else { "UDPv4" });
        if config.comp != Comp::None {
            out += ",comp-lzo";
        }
        if matches!(config.guard, Guard::Auth(_)) {
            out += ",keydir 0";
        }
        out += &format!(",cipher {},auth {digest},keysize {}", cipher.name(), cipher.key_len() * 8);
        if matches!(config.guard, Guard::Auth(_)) {
            out += ",tls-auth";
        }
        out + ",key-method 2,tls-server"
    }

    fn message(&self, session: &Arc<Session>, control: &mut Control, message: &str) {
        match message {
            "PUSH_REQUEST" => {
                // Repeated requests are not answered again: the reply is on its way.
                if !control.asked {
                    self.asked(session, control);
                }
            }
            // The session stays for a while, in case the client did not hear that this came.
            "EXIT" => self.exit(session, control, "exit message", Duration::from_secs(5)),
            _ => self.facts.event("message", json!({"client": session.number, "text": message})),
        }
    }

    fn exit(&self, session: &Session, control: &mut Control, how: &str, wait: Duration) {
        if session.up.swap(false, Ordering::Relaxed) {
            self.facts.exits.fetch_add(1, Ordering::Relaxed);
            self.facts.event("exit", json!({"client": session.number, "how": how}));
            control.ends = Some((Instant::now() + wait, "exit"));
        }
    }

    fn say(&self, control: &mut Control, message: &str) {
        let _ = control.state.tls.writer().write_all(&[message.as_bytes(), &[0]].concat());
    }

    fn refused(&self, session: &Session, control: &mut Control) {
        let why = control.deny.clone().unwrap_or_default();
        self.say(control, &if why.is_empty() { "AUTH_FAILED".to_string() } else { format!("AUTH_FAILED,{why}") });
        control.ends = Some((Instant::now() + Duration::from_secs(5), "auth failed"));
        self.facts.auth_failed.fetch_add(1, Ordering::Relaxed);
        self.facts.event("auth_failed", json!({"client": session.number, "user": control.user, "why": why}));
    }

    /// The client wants to know its address and all the rest.
    fn asked(&self, session: &Arc<Session>, control: &mut Control) {
        control.asked = true;
        if control.deny.is_some() {
            return self.refused(session, control);
        }
        let Some(place) = self.settle(session, control) else {
            control.deny = Some("no free address".into());
            return self.refused(session, control);
        };
        let config = &self.config;
        let mut push = Vec::new();
        let common = |push: &mut Vec<String>| {
            push.extend((config.ping > 0).then(|| format!("ping {}", config.ping)));
            push.extend((config.ping_restart > 0).then(|| format!("ping-restart {}", config.ping_restart)));
        };
        if config.pairs {
            common(&mut push);
            push.push(format!("ifconfig {} {}", place.v4, place.other));
            push.extend(config.push.iter().cloned());
            push.push(format!("route-gateway {}", place.other));
        } else {
            push.extend(config.push.iter().cloned());
            push.extend(config.dead6.iter().map(|text| format!("ifconfig-ipv6 {text}")));
            if let (Some(v6), Some(net6)) = (place.v6, config.net6) {
                push.push(format!("ifconfig-ipv6 {v6}/{} {}", net6.len, net6.host(1)));
            }
            push.push("topology subnet".into());
            common(&mut push);
            push.push(format!("ifconfig {} {}", place.v4, config.net.mask()));
        }
        if config.peer_ids && control.can & CAN_DATA_V2 != 0 {
            push.push(format!("peer-id {}", session.peer_id));
        }
        push.extend(control.token.as_ref().map(|token| format!("auth-token {token}")));
        // Only who can choose is told what was chosen.
        if !config.ciphers.is_empty() && (control.info.contains_key("IV_CIPHERS") || control.info.contains_key("IV_NCP")) {
            push.push(format!("cipher {}", control.cipher.name()));
        }
        let can = |bit: u32, text: &str| (control.can & bit != 0).then(|| text.to_string());
        match config.derivation {
            Derivation::Prf => {}
            Derivation::Ekm => push.extend(can(CAN_EKM, "key-derivation tls-ekm")),
            Derivation::Flags => {
                let mut flags = Vec::new();
                if control.can & CAN_CC_EXIT != 0 {
                    flags.push("cc-exit".to_string());
                    flags.extend(can(CAN_EKM, "tls-ekm"));
                } else {
                    push.extend(can(CAN_EKM, "key-derivation tls-ekm"));
                }
                flags.extend(can(CAN_DYN_TLS_CRYPT, "dyn-tls-crypt"));
                if !flags.is_empty() {
                    push.push(format!("protocol-flags {}", flags.join(" ")));
                }
                if control.info.contains_key("IV_MTU") {
                    push.push("tun-mtu 1500".into());
                }
            }
        }
        match config.comp {
            Comp::None => {}
            Comp::Lzo => push.push("comp-lzo no".into()),
            Comp::Stub => push.push("compress stub".into()),
            Comp::StubV2 => push.push("compress stub-v2".into()),
        }
        {
            let more = lock(&self.more);
            push.retain(|option| !more.1.iter().any(|name| option == name || option.starts_with(&format!("{name} "))));
            push.extend(more.0.iter().cloned());
        }
        // Too much for one message goes in several, and each but the last says so.
        let mut parts = vec![String::new()];
        for option in &push {
            if parts.last().is_some_and(|part| part.len() + option.len() > 900) {
                parts.push(String::new());
            }
            *parts.last_mut().expect("one at least") += &format!(",{option}");
        }
        let count = parts.len();
        for (at, part) in parts.iter().enumerate() {
            let tail = if count == 1 { "" } else if at + 1 < count { ",push-continuation 2" } else { ",push-continuation 1" };
            self.say(control, &format!("PUSH_REPLY{part}{tail}"));
        }
        control.pushed = true;
        session.since.store(seconds().to_bits(), Ordering::Relaxed);
        session.up.store(true, Ordering::Relaxed);
        self.facts.event("up", json!({"client": session.number, "address": place.v4.to_string(), "cipher": control.cipher.name(), "pushed": push}));
    }

    /// Gives a session its addresses.
    fn settle(&self, session: &Arc<Session>, control: &Control) -> Option<Place> {
        let config = &self.config;
        let size = 1u32 << (32 - u32::from(config.net.len));
        let (first, last) = if config.pairs { (0, size / 4 - 1) } else { (2, size - 2) };
        let index = {
            let mut pool = lock(&self.pool);
            let (used, next) = &mut *pool;
            let from = if self.fresh.load(Ordering::Relaxed) { first.max(*next) } else { first };
            let index = (from..=last).find(|index| !used.contains_key(index))?;
            *next = (*next).max(index + 1);
            used.insert(index, session.number);
            index
        };
        let host = if config.pairs { index * 4 + 1 } else { index };
        let v4 = config.net.host(host);
        let newer = config.peer_ids && control.can & CAN_DATA_V2 != 0;
        let around = 28 + if lock(&session.via).is_stream() { 14 } else { 0 };
        let head = around + if newer { 4 } else { 1 };
        let comp = usize::from(matches!(config.comp, Comp::Lzo | Comp::Stub));
        let room = if control.cipher.is_aead() {
            config.mssfix.saturating_sub(head + 20 + comp)
        } else {
            // Whole blocks, in them the number and at least a byte of padding.
            let blocks = config.mssfix.saturating_sub(head + config.digest.len() + 16) / 16 * 16;
            blocks.saturating_sub(4 + 1 + comp)
        };
        let place = Place {
            host: index,
            v4,
            other: if config.pairs { config.net.host(host + 1) } else { config.net.host(1) },
            v6: config.net6.map(|net6| net6.host(host)),
            segment: if config.mssfix == 0 { 0 } else { room.saturating_sub(40).max(500) as u16 },
        };
        *lock(&session.place) = Some(place.clone());
        let mut tables = self.tables_mut();
        tables.by_ip.insert(place.v4, session.clone());
        if let Some(v6) = place.v6 {
            tables.by_ip.insert(v6, session.clone());
        }
        Some(place)
    }

    // The data channel.

    fn data(&self, via: &Via, packet: &[u8], batch: &mut In) {
        let newer = packet[0] >> 3 == DATA_V2;
        let session = if newer {
            let Some(id) = packet.get(1..4) else { return self.bad() };
            self.tables().by_peer.get(&u32::from_be_bytes([0, id[0], id[1], id[2]])).cloned()
        } else {
            self.tables().by_way.get(&way(via)).cloned()
        };
        let Some(session) = session else { return self.bad() };
        with_buffer(|buffer| {
            let mut keys = lock(&session.rx);
            let Some(key) = &mut keys[usize::from(packet[0] & 7)] else { return self.bad() };
            let Some((id, data)) = key.key.open(packet, if newer { 4 } else { 1 }, buffer) else { return self.bad() };
            if !key.window.take(id) {
                return self.bad();
            }
            drop(keys);
            session.last_in.store(millis(), Ordering::Relaxed);
            // The packet is genuine, so this is where the client is now.
            if newer && !via.is_stream() {
                let mut known = lock(&session.via);
                if *known != *via {
                    self.facts.event("moved", json!({"client": session.number, "from": known.to_string(), "to": via.to_string()}));
                    *known = via.clone();
                    drop(known);
                    let mut tables = self.tables_mut();
                    tables.by_way.retain(|_, other| !Arc::ptr_eq(other, &session));
                    tables.by_way.insert(way(via), session.clone());
                }
            }
            let Some(data) = self.unpack(data) else { return self.bad() };
            if data == PING {
                session.pings_in.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if data.starts_with(&OCC) {
                if data.get(16) == Some(&OCC_EXIT) {
                    self.exit(&session, &mut lock(&session.control), "exit notice", Duration::ZERO);
                }
                return;
            }
            session.packets_in.fetch_add(1, Ordering::Relaxed);
            session.bytes_in.fetch_add(data.len() as u64, Ordering::Relaxed);
            let place = lock(&session.place).clone();
            match (Head::parse(data), place) {
                (Some(head), Some(place)) if head.src == place.v4 || Some(head.src) == place.v6 => {
                    place.clamp(data, &head);
                    batch.push(data);
                }
                // What goes to the address that leads nowhere is lost without a word.
                (Some(head), _) if head.src.is_ipv6() && self.config.dead6.is_some() => {}
                _ => {
                    self.facts.bad_source.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    /// Takes off what compression would have put around a packet.
    fn unpack<'a>(&self, data: &'a mut [u8]) -> Option<&'a mut [u8]> {
        match self.config.comp {
            Comp::None => Some(data),
            Comp::Lzo => match data.split_first_mut()? {
                (0xfa, rest) => Some(rest),
                _ => None,
            },
            Comp::Stub => {
                let last = data.len().checked_sub(1)?;
                if data[0] != 0xfb {
                    return None;
                }
                data[0] = data[last];
                Some(&mut data[..last])
            }
            Comp::StubV2 if data.first() == Some(&0x50) => match data.get(1)? {
                0 => Some(&mut data[2..]),
                _ => None,
            },
            Comp::StubV2 => Some(data),
        }
    }

    /// Sends a packet through the tunnel to a client.
    fn send(&self, session: &Session, data: &[u8], out: &mut Out) -> bool {
        let mut tx = lock(&session.tx);
        let tx = &mut *tx;
        let Some(key) = &mut tx.now else { return false };
        let mut changed = Vec::new();
        let data = match self.config.comp {
            Comp::None => data,
            Comp::StubV2 if data.first() != Some(&0x50) => data,
            Comp::StubV2 => {
                changed.extend_from_slice(&[0x50, 0]);
                changed.extend_from_slice(data);
                &changed
            }
            Comp::Lzo => {
                changed.push(0xfa);
                changed.extend_from_slice(data);
                &changed
            }
            Comp::Stub => {
                let Some((first, rest)) = data.split_first() else { return false };
                changed.push(0xfb);
                changed.extend_from_slice(rest);
                changed.push(*first);
                &changed
            }
        };
        tx.space.clear();
        key.key.seal(&key.head, key.next, data, &mut tx.space);
        key.next = key.next.wrapping_add(1);
        let via = lock(&session.via).clone();
        out.send(&via, &tx.space);
        session.last_out.store(millis(), Ordering::Relaxed);
        true
    }

    fn sessions(&self) -> Vec<Arc<Session>> {
        let mut all: Vec<Arc<Session>> = self.tables().by_sid.values().cloned().collect();
        all.sort_by_key(|session| session.number);
        all
    }

    fn chosen(&self, args: &Value) -> Result<Vec<Arc<Session>>, String> {
        let all = self.sessions();
        match args["client"].as_u64() {
            None => Ok(all),
            Some(number) => match all.into_iter().find(|session| session.number == number) {
                Some(session) => Ok(vec![session]),
                None => Err(format!("there is no client {number}")),
            },
        }
    }

    /// Says something to clients on the control channel; returns to how many.
    fn tell(&self, args: &Value, message: &str, ends: Option<&'static str>, out: &mut Out) -> Result<Value, String> {
        let mut told = 0;
        for session in self.chosen(args)? {
            let mut control = lock(&session.control);
            let control = &mut *control;
            if control.state.done {
                self.say(control, message);
                if let Some(why) = ends {
                    control.ends = Some((Instant::now() + Duration::from_secs(5), why));
                }
                self.drive(&session, control);
                self.flush(&session, control, Instant::now(), out);
                told += 1;
            }
        }
        Ok(json!({"told": told}))
    }
}

fn new_secret() -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &random::<32>())
}

fn next_key(id: u8) -> u8 {
    if id == 7 { 1 } else { id + 1 }
}

impl Vpn for Ovpn {
    fn outer(&self, via: &Via, packet: &[u8], batch: &mut In, out: &mut Out) {
        match packet.first().map(|first| first >> 3) {
            Some(DATA_V1 | DATA_V2) => {
                if !self.first_only.load(Ordering::Relaxed) {
                    self.data(via, packet, batch);
                }
            }
            Some(SOFT_RESET | CONTROL | ACK | RESET_CLIENT | RESET_CLIENT_V3 | CONTROL_WKC) => self.controlled(via, packet, out),
            _ => self.bad(),
        }
    }

    fn inner(&self, packet: &[u8], out: &mut Out) {
        let Some(head) = Head::parse(packet) else { return };
        let Some(session) = self.tables().by_ip.get(&head.dst).cloned() else { return };
        if self.first_only.load(Ordering::Relaxed) || !session.up.load(Ordering::Relaxed) {
            return;
        }
        // What does not fit into the connection is lost before it gets a number: over TCP the
        // client would take nothing that comes after a gap.
        if out.full(&lock(&session.via)) {
            return self.facts.crowded(head.ports(packet).map_or(0, |(_, to)| to));
        }
        let sent = if util::is_syn(packet, &head) {
            let mut changed = packet.to_vec();
            if let Some(place) = &*lock(&session.place) {
                place.clamp(&mut changed, &head);
            }
            self.send(&session, &changed, out)
        } else {
            self.send(&session, packet, out)
        };
        if sent {
            session.packets_out.fetch_add(1, Ordering::Relaxed);
            session.bytes_out.fetch_add(packet.len() as u64, Ordering::Relaxed);
        }
    }

    fn tick(&self, out: &mut Out) {
        let (now, ms) = (Instant::now(), millis());
        let silent = self.first_only.load(Ordering::Relaxed);
        for session in self.sessions() {
            let mut end = None;
            {
                let mut control = lock(&session.control);
                let control = &mut *control;
                if let Some((at, why)) = control.ends
                    && at <= now
                {
                    end = Some(why);
                } else if !control.state.done && now > control.state.begun + self.config.hand_window {
                    end = Some("no key exchange in time");
                } else if silent {
                    continue;
                }
                if end.is_none() {
                    if control.state.agreed && control.pushed && control.renew_at.is_some_and(|at| at <= now) {
                        control.renew_at = None;
                        self.begin_renewal(control);
                    }
                    self.flush(&session, control, now, out);
                }
            }
            if end.is_none() && session.up.load(Ordering::Relaxed) {
                lock(&session.tx).turn(now);
                let (last_in, last_out) = (session.last_in.load(Ordering::Relaxed), session.last_out.load(Ordering::Relaxed));
                if self.config.ping > 0 && ms >= last_out + self.config.ping * 1000 && self.send(&session, &PING, out) {
                    session.pings_out.fetch_add(1, Ordering::Relaxed);
                }
                // A server waits twice as long as it tells its clients to.
                if self.config.ping_restart > 0 && ms > last_in + self.config.ping_restart * 2000 {
                    end = Some("silent for too long");
                }
            }
            if let Some(why) = end {
                self.remove(&session, why);
            }
        }
    }

    fn gone(&self, via: &Via) {
        let session = self.tables().by_way.get(&way(via)).cloned();
        if let Some(session) = session {
            self.remove(&session, "connection closed");
        }
    }

    fn refuses(&self) -> bool {
        self.refuse.load(Ordering::Relaxed)
    }

    fn command(&self, what: &str, args: &Value, out: &mut Out) -> Option<Result<Value, String>> {
        let on = args["on"].as_bool().unwrap_or(true);
        let text = |name: &str| args[name].as_str().unwrap_or_default().to_string();
        Some((|| {
            match what {
                "refuse" => self.refuse.store(on, Ordering::Relaxed),
                "first_only" => self.first_only.store(on, Ordering::Relaxed),
                "fresh" => self.fresh.store(on, Ordering::Relaxed),
                "forget" => {
                    for session in self.chosen(args)? {
                        self.remove(&session, "forgotten");
                    }
                    // Nor does it know the ids again that it gave before.
                    *lock(&self.secret) = new_secret();
                    self.facts.event("forgotten", json!({}));
                }
                "renegotiate" => {
                    let mut asked = 0;
                    for session in self.chosen(args)? {
                        let mut control = lock(&session.control);
                        let control = &mut *control;
                        if control.state.agreed && control.pushed {
                            self.begin_renewal(control);
                            self.flush(&session, control, Instant::now(), out);
                            asked += 1;
                        } else if control.state.done && control.pushed {
                            // As soon as the client has the keys of the last time.
                            control.renew_at = Some(Instant::now());
                            asked += 1;
                        }
                    }
                    return Ok(json!({"asked": asked}));
                }
                "auth_failed" => {
                    *lock(&self.deny) = on.then(|| text("text"));
                    if args["now"].as_bool().unwrap_or(false) {
                        let why = text("text");
                        let message = if why.is_empty() { "AUTH_FAILED".to_string() } else { format!("AUTH_FAILED,{why}") };
                        return self.tell(args, &message, Some("auth failed"), out);
                    }
                }
                "restart" => {
                    let why = text("text");
                    return self.tell(args, &if why.is_empty() { "RESTART".to_string() } else { format!("RESTART,{why}") }, Some("restart"), out);
                }
                "halt" => {
                    let why = text("text");
                    return self.tell(args, &if why.is_empty() { "HALT".to_string() } else { format!("HALT,{why}") }, Some("halt"), out);
                }
                "say" => return self.tell(args, &text("text"), None, out),
                "certificate" => {
                    let name = text("is");
                    let look = LOOKS.iter().find(|(known, _)| *known == name).ok_or_else(|| format!("{name}: there are {}", LOOKS.map(|(known, _)| known).join(", ")))?.1;
                    self.config.shown.look(look)?;
                }
                "push" => {
                    let list = |name: &str| args[name].as_array().map(|list| list.iter().filter_map(|text| text.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
                    *lock(&self.more) = (list("add"), list("drop"));
                }
                _ => return Err(format!("{what}: no such command for OpenVPN")),
            }
            Ok(json!({}))
        })())
    }

    fn facts(&self) -> Value {
        let clients: Vec<Value> = self
            .sessions()
            .iter()
            .map(|session| {
                let control = lock(&session.control);
                let place = lock(&session.place).clone();
                let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
                let head = lock(&session.tx).now.as_ref().map(|key| key.head.clone());
                json!({
                    "client": session.number,
                    "from": lock(&session.via).to_string(),
                    "address": place.as_ref().map(|place| place.v4.to_string()),
                    "address6": place.as_ref().and_then(|place| place.v6).map(|v6| v6.to_string()),
                    "up": session.up.load(Ordering::Relaxed),
                    "since": f64::from_bits(get(&session.since)),
                    "last_in": get(&session.last_in) as f64 / 1000.0,
                    "peer_id": session.peer_id,
                    "key": control.state.id,
                    "sends_with": head.as_ref().map(|head| head[0] & 7),
                    "data": head.as_ref().map(|head| if head[0] >> 3 == DATA_V2 { "v2" } else { "v1" }),
                    "cipher": control.cipher.name(),
                    "derivation": if control.ekm { "tls-ekm" } else { "prf" },
                    "later_wrap": control.later.is_some(),
                    "tls": control.tls,
                    "suite": control.suite,
                    "name": control.who,
                    "user": control.user,
                    "options": control.options,
                    "info": control.info,
                    "handshakes": get(&session.renewed) + u64::from(session.up.load(Ordering::Relaxed)),
                    "renegotiations": get(&session.renewed),
                    "pings_in": get(&session.pings_in),
                    "pings_out": get(&session.pings_out),
                    "packets_in": get(&session.packets_in),
                    "bytes_in": get(&session.bytes_in),
                    "packets_out": get(&session.packets_out),
                    "bytes_out": get(&session.bytes_out),
                })
            })
            .collect();
        json!({"clients": clients, "clients_total": self.number.load(Ordering::Relaxed)})
    }
}
