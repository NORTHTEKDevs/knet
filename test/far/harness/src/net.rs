// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The network between the two ends, in virtual time (microseconds), and a
// readable print of a packet.
use crate::far::Addr;
use crate::rt::{next, sum};

pub struct Rng(pub u64);
impl Rng {
    pub fn u(&mut self) -> u64 { next(&mut self.0) }
    pub fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.u() % n } }
    pub fn range(&mut self, a: u64, b: u64) -> u64 { a + self.below(b - a + 1) }
    pub fn chance(&mut self, p: f64) -> bool { p > 0.0 && (self.u() >> 11) as f64 / ((1u64 << 53) as f64) < p }
    // more small numbers than big ones: every size is as likely as its double
    pub fn wide(&mut self, a: u64, b: u64) -> u64 {
        let (x, y) = ((a.max(1) as f64).ln(), (b.max(1) as f64).ln());
        let r = (self.u() >> 11) as f64 / ((1u64 << 53) as f64);
        ((x + (y - x) * r).exp() as u64).clamp(a, b)
    }
    pub fn pick<T: Copy>(&mut self, of: &[T]) -> T { of[self.below(of.len() as u64) as usize] }
}

// One direction of the way.
#[derive(Clone, Debug)]
pub struct Way {
    pub rate: u64,      // bits per second at the narrowest place, 0: no limit
    pub queue: u64,     // bytes that may wait there
    pub delay: u64,     // us
    pub jitter: u64,    // us, keeps the order
    pub loss: f64,      // each packet for itself
    pub burst: f64,     // how often a row of losses starts
    pub burst_for: u64, // us, its mean length
    pub late: f64,      // share of packets that others overtake
    pub late_by: u64,   // us
    pub twice: f64,
    pub bad: f64,       // one byte changed
    pub mtu: usize,
    pub icmp: bool,     // says so when a packet is too big
}
impl Default for Way {
    fn default() -> Way {
        Way { rate: 0, queue: 1 << 20, delay: 0, jitter: 0, loss: 0.0, burst: 0.0, burst_for: 0, late: 0.0, late_by: 0, twice: 0.0, bad: 0.0, mtu: 65535, icmp: true }
    }
}

pub struct Link {
    pub way: Way,
    free_at: u64, // ns
    last: u64,
    burst_to: u64,
    pub sent: u64,
    pub bytes: u64,
    pub lost: u64,
    pub full: u64,
    pub most: u64,
    pub down_from: u64,
    pub down_to: u64,
}

impl Link {
    pub fn new(way: Way) -> Link {
        Link { way, free_at: 0, last: 0, burst_to: 0, sent: 0, bytes: 0, lost: 0, full: 0, most: 0, down_from: 0, down_to: 0 }
    }
    // Returns what a router says to the sender.
    pub fn send(&mut self, t: u64, mut p: Vec<u8>, rng: &mut Rng, out: &mut Vec<(u64, Vec<u8>)>) -> Option<Vec<u8>> {
        let w = &self.way;
        self.sent += 1;
        self.bytes += p.len() as u64;
        if p.len() > w.mtu {
            self.lost += 1;
            return if w.icmp { too_big(&p, w.mtu) } else { None };
        }
        if t >= self.down_from && t < self.down_to { self.lost += 1; return None }
        let mut at = t;
        if w.rate > 0 {
            let now = t * 1000;
            let wait = self.free_at.saturating_sub(now);
            let waiting = (wait as u128 * w.rate as u128 / 8_000_000_000) as u64;
            self.most = self.most.max(waiting);
            if waiting + p.len() as u64 > w.queue { self.full += 1; return None }
            self.free_at = self.free_at.max(now) + p.len() as u64 * 8_000_000_000 / w.rate;
            at = self.free_at / 1000;
        }
        if at >= self.burst_to && rng.chance(w.burst) { self.burst_to = at + 1 + rng.below(2 * w.burst_for) }
        if at < self.burst_to || rng.chance(w.loss) { self.lost += 1; return None }
        at += w.delay;
        if w.jitter > 0 { at += rng.below(w.jitter) }
        if rng.chance(w.late) { at += 1 + rng.below(w.late_by) } else { at = at.max(self.last); self.last = at }
        if rng.chance(w.twice) { out.push((at + rng.below(w.late_by.max(1000)), p.clone())) }
        if rng.chance(w.bad) {
            let i = rng.below(p.len() as u64) as usize;
            p[i] ^= rng.range(1, 255) as u8;
        }
        out.push((at, p));
        None
    }
}

pub fn v4_head(src: &[u8], dst: &[u8], proto: u8, n: usize) -> Vec<u8> {
    let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
    h[2..4].copy_from_slice(&((20 + n) as u16).to_be_bytes());
    h.extend_from_slice(src);
    h.extend_from_slice(dst);
    let s = !(sum(&h) as u16);
    h[10..12].copy_from_slice(&s.to_be_bytes());
    h
}
pub fn v6_head(src: &[u8], dst: &[u8], proto: u8, n: usize) -> Vec<u8> {
    let mut h = vec![0x60, 0, 0, 0, 0, 0, proto, 64];
    h[4..6].copy_from_slice(&(n as u16).to_be_bytes());
    h.extend_from_slice(src);
    h.extend_from_slice(dst);
    h
}
// Header length of the IP packet, addresses.
pub fn ends(p: &[u8]) -> Option<(usize, &[u8], &[u8], u8)> {
    if p.len() >= 20 && p[0] >> 4 == 4 { Some(((p[0] & 15) as usize * 4, &p[12..16], &p[16..20], p[9])) }
    else if p.len() >= 40 && p[0] >> 4 == 6 { Some((40, &p[8..24], &p[24..40], p[6])) }
    else { None }
}
// The checksum of TCP, UDP or ICMPv6 over a whole packet; `at` its place behind the IP header.
pub fn seal(p: &mut [u8], at: usize) {
    let Some((h, s, d, proto)) = ends(p) else { return };
    let mut x = sum(s) as u64 + sum(d) as u64 + proto as u64 + (p.len() - h) as u64;
    if h + at + 2 > p.len() { return }
    p[h + at] = 0;
    p[h + at + 1] = 0;
    x += sum(&p[h..]) as u64;
    while x >> 16 != 0 { x = (x & 65535) + (x >> 16) }
    let c = !(x as u16);
    p[h + at..h + at + 2].copy_from_slice(&c.to_be_bytes());
}
// Is it undamaged?
pub fn fine(p: &[u8]) -> bool {
    let Some((h, s, d, proto)) = ends(p) else { return false };
    if p.len() < h || (h == 20 && sum(&p[..h]) != 65535) { return false }
    let mut x = sum(s) as u64 + sum(d) as u64 + proto as u64 + (p.len() - h) as u64 + sum(&p[h..]) as u64;
    while x >> 16 != 0 { x = (x & 65535) + (x >> 16) }
    x == 65535
}
pub fn icmp(p: &[u8], from: Option<&[u8]>, kind: u8, code: u8, word: u32) -> Option<Vec<u8>> {
    let (h, s, d, proto) = ends(p)?;
    if h == 40 {
        if proto == 58 { return None }
        let body = &p[..p.len().min(1232)];
        let mut m = vec![kind, code, 0, 0];
        m.extend_from_slice(&word.to_be_bytes());
        m.extend_from_slice(body);
        let mut q = v6_head(from.unwrap_or(d), s, 58, m.len());
        q.extend_from_slice(&m);
        seal(&mut q, 2);
        Some(q)
    } else {
        if proto == 1 { return None }
        let body = &p[..p.len().min(h + 8)];
        let mut m = vec![kind, code, 0, 0];
        m.extend_from_slice(&word.to_be_bytes());
        m.extend_from_slice(body);
        let c = !(sum(&m) as u16);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let mut q = v4_head(from.unwrap_or(d), s, 1, m.len());
        q.extend_from_slice(&m);
        Some(q)
    }
}
fn too_big(p: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if p[0] >> 4 == 6 { icmp(p, None, 2, 0, mtu as u32) } else { icmp(p, None, 3, 4, mtu as u32) }
}

pub fn u16be(p: &[u8], at: usize) -> u16 { u16::from_be_bytes([p[at], p[at + 1]]) }
pub fn u32be(p: &[u8], at: usize) -> u32 { u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]]) }

#[derive(Default, Clone, Debug)]
pub struct Seg {
    pub src: Vec<u8>, pub dst: Vec<u8>, pub sport: u16, pub dport: u16,
    pub seq: u32, pub ack: u32, pub flags: u8, pub win: u16, pub len: usize, pub data_at: usize,
    pub sack: Vec<(u32, u32)>, pub mss: Option<u16>, pub scale: Option<u8>, pub sack_ok: bool,
}
pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

pub fn tcp(p: &[u8]) -> Option<Seg> {
    let (h, s, d, proto) = ends(p)?;
    if proto != 6 || p.len() < h + 20 { return None }
    let off = (p[h + 12] >> 4) as usize * 4;
    if off < 20 || h + off > p.len() { return None }
    let mut g = Seg {
        src: s.to_vec(), dst: d.to_vec(), sport: u16be(p, h), dport: u16be(p, h + 2), seq: u32be(p, h + 4), ack: u32be(p, h + 8),
        flags: p[h + 13], win: u16be(p, h + 14), len: p.len() - h - off, data_at: h + off, ..Default::default()
    };
    let mut i = h + 20;
    while i < h + off {
        if p[i] == 0 { break }
        if p[i] == 1 { i += 1; continue }
        if i + 1 >= h + off { break }
        let n = p[i + 1] as usize;
        if n < 2 || i + n > h + off { break }
        match p[i] {
            2 if n == 4 => g.mss = Some(u16be(p, i + 2)),
            3 if n == 3 => g.scale = Some(p[i + 2]),
            4 if n == 2 => g.sack_ok = true,
            5 => { let mut j = i + 2; while j + 8 <= i + n { g.sack.push((u32be(p, j), u32be(p, j + 4))); j += 8 } }
            _ => {}
        }
        i += n;
    }
    Some(g)
}

// The numbers relative to the first ones seen, so that they can be read.
#[derive(Default)]
pub struct Trace { pub on: bool, zero: std::collections::HashMap<(u16, u16), u32>, scale: std::collections::HashMap<(u16, u16), u8> }
impl Trace {
    pub fn show(&mut self, t: u64, dir: &str, p: &[u8]) -> bool {
        if !self.on { return false }
        let Some(g) = tcp(p) else {
            println!("{:>12.3} {dir} {} bytes", t as f64 / 1000.0, p.len());
            return true;
        };
        let o = crate::ONLY.load(std::sync::atomic::Ordering::Relaxed);
        if o != 0 && g.sport != o && g.dport != o { return false }
        let k = (g.sport, g.dport);
        if g.flags & SYN != 0 { self.zero.insert(k, g.seq); self.scale.insert(k, g.scale.unwrap_or(0)); }
        let z = *self.zero.entry(k).or_insert(g.seq);
        let y = *self.zero.entry((g.dport, g.sport)).or_insert(g.ack);
        let mut f = String::new();
        for (b, c) in [(SYN, 'S'), (FIN, 'F'), (RST, 'R'), (PSH, 'P'), (ACK, '.')] { if g.flags & b != 0 { f.push(c) } }
        let rel = |a: u32, z: u32| (a.wrapping_sub(z) as i32) as i64;
        let s = if g.flags & SYN != 0 { 0 } else { *self.scale.get(&k).unwrap_or(&0) };
        let mut l = format!("{:>12.3} {dir} {}-{} {f} {}+{} ack {} win {}", t as f64 / 1000.0, g.sport, g.dport, rel(g.seq, z), g.len, rel(g.ack, y), (g.win as u64) << s);
        for (a, b) in &g.sack { l += &format!(" [{} {}]", rel(*a, y), rel(*b, y)) }
        println!("{l}");
        true
    }
}

// Packets made by hand.
pub fn packet(src: &Addr, dst: &Addr, proto: u8, body: &[u8]) -> Vec<u8> {
    let mut p = if src[..10] == [0; 10] { v4_head(&src[12..], &dst[12..], proto, body.len()) } else { v6_head(src, dst, proto, body.len()) };
    p.extend_from_slice(body);
    p
}
#[derive(Clone, Debug)]
pub struct T { pub sport: u16, pub dport: u16, pub seq: u32, pub ack: u32, pub flags: u8, pub win: u16, pub opts: Vec<u8>, pub data: Vec<u8> }
pub fn tcp_packet(src: &Addr, dst: &Addr, t: &T) -> Vec<u8> {
    let mut o = t.opts.clone();
    while o.len() & 3 != 0 { o.push(1) }
    let mut b = vec![];
    b.extend_from_slice(&t.sport.to_be_bytes());
    b.extend_from_slice(&t.dport.to_be_bytes());
    b.extend_from_slice(&t.seq.to_be_bytes());
    b.extend_from_slice(&t.ack.to_be_bytes());
    b.push(((5 + o.len() / 4) << 4) as u8);
    b.push(t.flags);
    b.extend_from_slice(&t.win.to_be_bytes());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&o);
    b.extend_from_slice(&t.data);
    let mut p = packet(src, dst, 6, &b);
    seal(&mut p, 16);
    p
}
pub fn udp_packet(src: &Addr, sport: u16, dst: &Addr, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![];
    b.extend_from_slice(&sport.to_be_bytes());
    b.extend_from_slice(&dport.to_be_bytes());
    b.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(data);
    let mut p = packet(src, dst, 17, &b);
    let h = p.len() - b.len();
    seal(&mut p, 6);
    if p[h + 6] == 0 && p[h + 7] == 0 { p[h + 6] = 255; p[h + 7] = 255 }
    p
}
// The same in fragments of at most `mtu` bytes.
pub fn cut(p: &[u8], mtu: usize, id: u32) -> Vec<Vec<u8>> {
    let (h, _, _, proto) = ends(p).unwrap();
    let most = (mtu - h - if h == 40 { 8 } else { 0 }) & !7;
    let body = &p[h..];
    let mut v = vec![];
    let mut at = 0;
    while at < body.len() {
        let k = most.min(body.len() - at);
        let more = at + k < body.len();
        let mut q = p[..h].to_vec();
        if h == 20 {
            q[2..4].copy_from_slice(&((20 + k) as u16).to_be_bytes());
            q[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            q[6..8].copy_from_slice(&((at / 8) as u16 | if more { 0x2000 } else { 0 }).to_be_bytes());
            q[10] = 0;
            q[11] = 0;
            let s = !(sum(&q) as u16);
            q[10..12].copy_from_slice(&s.to_be_bytes());
        } else {
            q[4..6].copy_from_slice(&((8 + k) as u16).to_be_bytes());
            q[6] = 44;
            q.extend_from_slice(&[proto, 0]);
            q.extend_from_slice(&(at as u16 | more as u16).to_be_bytes());
            q.extend_from_slice(&id.to_be_bytes());
        }
        q.extend_from_slice(&body[at..at + k]);
        v.push(q);
        at += k;
    }
    v
}
// And put together again: all pieces must be there, in any order.
pub fn join(v: &[Vec<u8>]) -> Option<Vec<u8>> {
    let (h, ..) = ends(v.first()?)?;
    let mut parts = vec![];
    let mut proto = 0;
    for q in v {
        let (at, more, body);
        if h == 20 {
            let w = u16be(q, 6);
            if w & 0x3fff == 0 { return if v.len() == 1 { Some(q.clone()) } else { None } }
            (at, more, body) = ((w & 8191) as usize * 8, w & 8192 != 0, &q[20..]);
            proto = q[9];
        } else {
            if q[6] != 44 { return if v.len() == 1 { Some(q.clone()) } else { None } }
            let w = u16be(q, 42);
            (at, more, body) = ((w & !7) as usize, w & 1 != 0, &q[48..]);
            proto = q[40];
        }
        if more && body.len() & 7 != 0 { return None }
        parts.push((at, more, body));
    }
    parts.sort_by_key(|p| p.0);
    let mut b = vec![];
    for (i, (at, more, body)) in parts.iter().enumerate() {
        if *at != b.len() || *more != (i + 1 < parts.len()) { return None }
        b.extend_from_slice(body);
    }
    let mut p = if h == 20 { v4_head(&v[0][12..16], &v[0][16..20], proto, b.len()) } else { v6_head(&v[0][8..24], &v[0][24..40], proto, b.len()) };
    p.extend_from_slice(&b);
    Some(p)
}
