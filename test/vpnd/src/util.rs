// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! Small things that several parts use: random bytes, times, text forms, and the headers of
//! IP packets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::rand::{SecureRandom, SystemRandom};

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    SystemRandom::new().fill(&mut bytes).expect("random bytes");
    bytes
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text.trim()).ok()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A thread that fails takes the program with it: half a server would be worse than none.
pub fn all_or_nothing() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("{info}");
        std::process::exit(101);
    }));
}

/// Lends a big buffer whose content is anything; clearing one for every packet would cost more
/// than the packet does.
pub fn with_buffer<R>(work: impl FnOnce(&mut [u8]) -> R) -> R {
    thread_local!(static BUFFERS: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) });
    let mut buffer = BUFFERS.with_borrow_mut(Vec::pop).unwrap_or_else(|| vec![0; 65536 + 256]);
    let result = work(&mut buffer);
    BUFFERS.with_borrow_mut(|buffers| buffers.push(buffer));
    result
}

/// A lock that another thread's panic does not break.
pub fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds since the program began, to the millisecond: the times in the facts.
pub fn seconds() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    (START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1000.0).round() / 1000.0
}

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMP6: u8 = 58;

/// What the header of an IP packet says.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    /// Where the transport header begins.
    pub at: usize,
    /// How long the packet is by its own word.
    pub len: usize,
    /// Set for a fragment that is not the first one, which has no transport header.
    pub later: bool,
    /// Set for any fragment.
    pub fragment: bool,
}

impl Head {
    pub fn parse(p: &[u8]) -> Option<Head> {
        match p.first()? >> 4 {
            4 if p.len() >= 20 => {
                let at = usize::from(p[0] & 15) * 4;
                let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
                if at < 20 || len < at || len > p.len() {
                    return None;
                }
                let flags = u16::from_be_bytes([p[6], p[7]]);
                Some(Head {
                    src: Ipv4Addr::new(p[12], p[13], p[14], p[15]).into(),
                    dst: Ipv4Addr::new(p[16], p[17], p[18], p[19]).into(),
                    proto: p[9],
                    at,
                    len,
                    later: flags & 0x1fff != 0,
                    fragment: flags & 0x3fff != 0,
                })
            }
            6 if p.len() >= 40 => {
                let len = 40 + usize::from(u16::from_be_bytes([p[4], p[5]]));
                if len > p.len() {
                    return None;
                }
                let take = |from: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&p[from..from + 16]).expect("sixteen bytes"));
                Some(Head { src: take(8).into(), dst: take(24).into(), proto: p[6], at: 40, len, later: false, fragment: p[6] == 44 })
            }
            _ => None,
        }
    }

    /// The two ports of a TCP or UDP packet.
    pub fn ports(&self, p: &[u8]) -> Option<(u16, u16)> {
        if self.later || !matches!(self.proto, TCP | UDP) || self.len < self.at + 4 {
            return None;
        }
        let at = self.at;
        Some((u16::from_be_bytes([p[at], p[at + 1]]), u16::from_be_bytes([p[at + 2], p[at + 3]])))
    }
}

/// The sum of the internet checksum, not yet folded.
fn sum(bytes: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        total += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        total += u64::from(*last) << 8;
    }
    total
}

fn fold(mut total: u64) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

fn addr_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// The checksum of a transport packet between two addresses.
fn transport_sum(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> u16 {
    let pseudo = sum(&addr_bytes(src)) + sum(&addr_bytes(dst)) + u64::from(proto) + body.len() as u64;
    !fold(pseudo + sum(body))
}

/// An IP packet with `body` behind a fresh header.
pub fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
            p[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
            p[4..6].copy_from_slice(&random::<2>());
            p.extend_from_slice(&src.octets());
            p.extend_from_slice(&dst.octets());
            let check = !fold(sum(&p));
            p[10..12].copy_from_slice(&check.to_be_bytes());
            p.extend_from_slice(body);
            p
        }
        _ => {
            let mut p = vec![0x60, 0, 0, 0, 0, 0, proto, 64];
            p[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
            p.extend_from_slice(&addr_bytes(src));
            p.extend_from_slice(&addr_bytes(dst));
            p.extend_from_slice(body);
            p
        }
    }
}

/// Why a destination cannot be reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Network,
    Host,
    Port,
    Prohibited,
}

/// The ICMP error `from` sends about `packet`, which carries the packet's first bytes.
pub fn icmp_error(from: IpAddr, packet: &[u8], why: Why) -> Option<Vec<u8>> {
    let head = Head::parse(packet)?;
    if head.src.is_ipv4() != from.is_ipv4() {
        return None;
    }
    let quote = &packet[..head.len.min(if from.is_ipv4() { 548 } else { 1192 })];
    let (kind, code, proto) = if from.is_ipv4() {
        let code = match why {
            Why::Network => 0,
            Why::Host => 1,
            Why::Port => 3,
            Why::Prohibited => 13,
        };
        (3u8, code, ICMP)
    } else {
        let code = match why {
            Why::Network => 0,
            Why::Prohibited => 1,
            Why::Host => 3,
            Why::Port => 4,
        };
        (1u8, code, ICMP6)
    };
    let mut body = vec![kind, code, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(quote);
    let check = if from.is_ipv4() { !fold(sum(&body)) } else { transport_sum(from, head.src, ICMP6, &body) };
    body[2..4].copy_from_slice(&check.to_be_bytes());
    Some(ip_packet(from, head.src, proto, &body))
}

/// The UDP datagram that went from `src` to `dst`, as far as an ICMP error quotes it.
pub fn udp_quote(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&src.port().to_be_bytes());
    body.extend_from_slice(&dst.port().to_be_bytes());
    body.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(payload);
    let check = transport_sum(src.ip(), dst.ip(), UDP, &body);
    body[6..8].copy_from_slice(&(if check == 0 { 0xffff } else { check }).to_be_bytes());
    ip_packet(src.ip(), dst.ip(), UDP, &body)
}

/// An echo request with this number: clients make them.
#[allow(dead_code)]
pub fn echo_request(src: IpAddr, dst: IpAddr, number: u16) -> Vec<u8> {
    let (proto, kind) = if src.is_ipv4() { (ICMP, 8) } else { (ICMP6, 128) };
    let mut body = vec![kind, 0, 0, 0, 0x7a, 0x7a];
    body.extend_from_slice(&number.to_be_bytes());
    body.extend_from_slice(b"are you there");
    let check = if proto == ICMP { !fold(sum(&body)) } else { transport_sum(src, dst, ICMP6, &body) };
    body[2..4].copy_from_slice(&check.to_be_bytes());
    ip_packet(src, dst, proto, &body)
}

/// The answer to an echo request, if `packet` is a whole one.
pub fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let head = Head::parse(packet)?;
    if head.fragment || head.len < head.at + 8 {
        return None;
    }
    let mut body = packet[head.at..head.len].to_vec();
    let answer = match (head.proto, body[0]) {
        (ICMP, 8) => 0,
        (ICMP6, 128) => 129,
        _ => return None,
    };
    body[0] = answer;
    body[2..4].fill(0);
    let check = if head.proto == ICMP { !fold(sum(&body)) } else { transport_sum(head.dst, head.src, ICMP6, &body) };
    body[2..4].copy_from_slice(&check.to_be_bytes());
    Some(ip_packet(head.dst, head.src, head.proto, &body))
}

pub fn is_echo_request(packet: &[u8], head: &Head) -> bool {
    !head.later && head.len >= head.at + 8 && matches!((head.proto, packet[head.at]), (ICMP, 8) | (ICMP6, 128))
}

/// Whether a packet begins a TCP connection, or answers one that does.
pub fn is_syn(packet: &[u8], head: &Head) -> bool {
    head.proto == TCP && !head.later && head.len >= head.at + 20 && packet[head.at + 13] & 2 != 0
}

/// Lowers the segment size that a SYN announces to `most`, as OpenVPN's mssfix does.
pub fn clamp_mss(packet: &mut [u8], most: u16) {
    let Some(head) = Head::parse(packet) else { return };
    if !is_syn(packet, &head) {
        return;
    }
    let end = (head.at + usize::from(packet[head.at + 12] >> 4) * 4).min(head.len);
    let mut at = head.at + 20;
    while at < end {
        match packet[at] {
            0 => return,
            1 => at += 1,
            2 if at + 4 <= end && packet[at + 1] == 4 => {
                if u16::from_be_bytes([packet[at + 2], packet[at + 3]]) > most {
                    packet[at + 2..at + 4].copy_from_slice(&most.to_be_bytes());
                    packet[head.at + 16..head.at + 18].fill(0);
                    let check = transport_sum(head.src, head.dst, TCP, &packet[head.at..head.len]);
                    packet[head.at + 16..head.at + 18].copy_from_slice(&check.to_be_bytes());
                }
                return;
            }
            _ => {
                let Some(len) = packet.get(at + 1).copied().filter(|len| *len >= 2) else { return };
                at += usize::from(len);
            }
        }
    }
}

/// A network such as `127.77.0.0/16`, or a single address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}

impl Net {
    pub fn parse(text: &str) -> Option<Net> {
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (addr.parse::<IpAddr>().ok()?, len.parse::<u8>().ok()?),
            None => {
                let addr = text.parse::<IpAddr>().ok()?;
                (addr, if addr.is_ipv4() { 32 } else { 128 })
            }
        };
        (len <= if addr.is_ipv4() { 32 } else { 128 }).then_some(Net { addr, len })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (own, other, width) = match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(u32::from(a)), u128::from(u32::from(b)), 32),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
            _ => return false,
        };
        let drop = width - u32::from(self.len);
        drop >= 128 || (own >> drop) == (other >> drop)
    }

    /// The address with this number inside the network.
    pub fn host(&self, number: u32) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let mask = if self.len == 0 { 0 } else { u32::MAX << (32 - u32::from(self.len)) };
                Ipv4Addr::from((u32::from(a) & mask) + number).into()
            }
            IpAddr::V6(a) => {
                let mask = if self.len == 0 { 0 } else { u128::MAX << (128 - u32::from(self.len)) };
                Ipv6Addr::from((u128::from(a) & mask) + u128::from(number)).into()
            }
        }
    }

    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(if self.len == 0 { 0 } else { u32::MAX << (32 - u32::from(self.len.min(32))) })
    }
}

/// Numbers that look random and are the same for the same seed: what trouble decides with.
pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xd1b5_4a32_d192_ed03)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// From 0 up to but not including 1.
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn hits(&mut self, chance: f64) -> bool {
        chance > 0.0 && self.unit() < chance
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(packet: &[u8]) -> bool {
        let head = Head::parse(packet).unwrap();
        let body = &packet[head.at..head.len];
        let ip_ok = head.src.is_ipv6() || fold(sum(&packet[..head.at])) == 0xffff;
        let ok = if head.proto == ICMP { fold(sum(body)) == 0xffff } else { transport_sum(head.src, head.dst, head.proto, body) == 0 };
        ip_ok && ok
    }

    #[test]
    fn errors_and_echoes_have_right_checksums() {
        for (a, b) in [("10.0.0.2", "127.77.1.5"), ("fd00::2", "fd77::5")] {
            let (a, b): (IpAddr, IpAddr) = (a.parse().unwrap(), b.parse().unwrap());
            let sent = udp_quote(SocketAddr::new(a, 4000), SocketAddr::new(b, 53), b"question");
            assert!(check(&sent));
            let error = icmp_error(b, &sent, Why::Port).unwrap();
            assert!(check(&error));
            let head = Head::parse(&error).unwrap();
            assert_eq!((head.src, head.dst), (b, a));
            assert_eq!(&error[head.at + 8..head.len], &sent[..]);
            let ping = echo_request(a, b, 7);
            assert!(check(&ping));
            let pong = echo_reply(&ping).unwrap();
            assert!(check(&pong));
            assert_eq!(&pong[pong.len() - 13..], b"are you there");
        }
    }

    #[test]
    fn a_syn_gets_a_smaller_segment_size() {
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.2".parse().unwrap(), "127.77.1.5".parse().unwrap());
        let mut body = vec![0x10, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x70, 2, 0xff, 0xff, 0, 0, 0, 0, 1, 3, 3, 9, 2, 4, 5, 0xb4];
        let sum = transport_sum(a, b, TCP, &body);
        body[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut syn = ip_packet(a, b, TCP, &body);
        assert!(check(&syn));
        clamp_mss(&mut syn, 1300);
        assert!(check(&syn));
        assert_eq!(&syn[syn.len() - 2..], &1300u16.to_be_bytes());
        clamp_mss(&mut syn, 1400);
        assert_eq!(&syn[syn.len() - 2..], &1300u16.to_be_bytes(), "a smaller one stays");
    }

    #[test]
    fn networks_hold_what_they_should() {
        let net = Net::parse("127.77.0.0/16").unwrap();
        assert!(net.contains("127.77.200.1".parse().unwrap()));
        assert!(!net.contains("127.78.0.1".parse().unwrap()));
        assert_eq!(Net::parse("10.42.0.0/21").unwrap().host(5), "10.42.0.5".parse::<IpAddr>().unwrap());
        assert_eq!(Net::parse("10.42.0.0/21").unwrap().mask(), Ipv4Addr::new(255, 255, 248, 0));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Net::parse("10.0.0.0/33").is_none());
    }
}
