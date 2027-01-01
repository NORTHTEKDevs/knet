// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The "Windows" end of the test device: one packet per UDP datagram, with
// optional loss, repetition and reordering, and a shift of sequence numbers.
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use std::collections::VecDeque;
use std::net::UdpSocket;
use std::os::windows::io::AsRawSocket;

#[repr(C)]
pub struct PollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSAPoll(fds: *mut PollFd, n: u32, timeout: i32) -> i32;
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

pub fn sum(data: &[u8], start: u32) -> u32 {
    let mut s = start as u64;
    let mut i = 0;
    while i + 1 < data.len() {
        s += u16::from_be_bytes([data[i], data[i + 1]]) as u64;
        i += 2;
    }
    if i < data.len() {
        s += (data[i] as u64) << 8;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u32
}

/// (version, protocol, offset of the upper header, its length)
pub fn parse(p: &[u8]) -> Option<(u8, u8, usize, usize)> {
    if p.len() < 20 {
        return None;
    }
    match p[0] >> 4 {
        4 => {
            let ihl = (p[0] & 15) as usize * 4;
            let total = u16::from_be_bytes([p[2], p[3]]) as usize;
            if ihl < 20 || total < ihl || total > p.len() {
                return None;
            }
            Some((4, p[9], ihl, total - ihl))
        }
        6 if p.len() >= 40 => {
            let len = u16::from_be_bytes([p[4], p[5]]) as usize;
            if 40 + len > p.len() {
                return None;
            }
            Some((6, p[6], 40, len))
        }
        _ => None,
    }
}

/// Puts correct checksums on a packet, as far as its shape allows.
pub fn fix(p: &mut [u8]) {
    let Some((v, proto, at, len)) = parse(p) else { return };
    if v == 4 {
        p[10] = 0;
        p[11] = 0;
        let c = !(sum(&p[..at], 0) as u16);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let field = match proto {
        6 if len >= 20 => at + 16,
        17 if len >= 8 => at + 6,
        1 | 58 if len >= 4 => at + 2,
        _ => return,
    };
    let len = if proto == 17 {
        let u = u16::from_be_bytes([p[at + 4], p[at + 5]]) as usize;
        if u < 8 || u > len {
            return;
        }
        u
    } else {
        len
    };
    p[field] = 0;
    p[field + 1] = 0;
    let addrs = if v == 4 { sum(&p[12..20], 0) } else { sum(&p[8..40], 0) };
    let start = if proto == 1 { 0 } else { addrs + proto as u32 + len as u32 };
    let mut c = !(sum(&p[at..at + len], start) as u16);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    p[field..field + 2].copy_from_slice(&c.to_be_bytes());
}

/// True when every checksum of the packet is right.
pub fn check(p: &[u8]) -> bool {
    let Some((v, proto, at, len)) = parse(p) else { return false };
    if v == 4 && sum(&p[..at], 0) != 0xffff {
        return false;
    }
    if v == 4 && (u16::from_be_bytes([p[6], p[7]]) & 0x3fff) != 0 {
        return true;
    }
    if proto == 44 {
        return true;
    }
    let addrs = if v == 4 { sum(&p[12..20], 0) } else { sum(&p[8..40], 0) };
    let start = if proto == 1 { 0 } else { addrs + proto as u32 + len as u32 };
    sum(&p[at..at + len], start) == 0xffff
}

pub struct Link {
    pub sock: UdpSocket,
    pub rng: Rng,
    pub fault: u64, // percent of each: drop, repeat, hold back
    pub shift: Option<u32>,
    off: Option<u32>,
    held_in: Option<Vec<u8>>,
    held_out: Option<Vec<u8>>,
    ready: VecDeque<Vec<u8>>,
    pub budget: usize,
    pub got: u64,
    pub sent: u64,
    pub bad: u64,
    pub dropped: u64,
    pub seen_icmp: Vec<Vec<u8>>,
    pub seen_frag: Vec<Vec<u8>>,
    pub syn_acks: u64,
    high: Option<u32>,
    pub again: u64,
    pub data_segs: u64,
    pub gaps: Vec<u128>,
    last_data: Option<std::time::Instant>,
    pub rsts: u64,
    pub min_seq_high: bool,
    pub wrapped: bool,
}

impl Link {
    pub fn new(sock: UdpSocket) -> Self {
        sock.set_nonblocking(true).unwrap();
        let s2 = socket2::SockRef::from(&sock);
        s2.set_recv_buffer_size(8 << 20).unwrap();
        s2.set_send_buffer_size(8 << 20).unwrap();
        Link {
            sock,
            rng: Rng(0x2545f4914f6cdd1d),
            fault: 0,
            shift: None,
            off: None,
            held_in: None,
            held_out: None,
            ready: VecDeque::new(),
            budget: 64,
            got: 0,
            sent: 0,
            bad: 0,
            dropped: 0,
            seen_icmp: Vec::new(),
            seen_frag: Vec::new(),
            syn_acks: 0,
            high: None,
            again: 0,
            data_segs: 0,
            gaps: Vec::new(),
            last_data: None,
            rsts: 0,
            min_seq_high: false,
            wrapped: false,
        }
    }

    pub fn raw_send(&mut self, p: &[u8]) {
        // Loopback drops when the far queue is full; that is loss too.
        let _ = self.sock.send(p);
        self.sent += 1;
    }

    pub fn raw_recv(&mut self) -> Option<Vec<u8>> {
        let mut buf = [0u8; 65536];
        match self.sock.recv(&mut buf) {
            Ok(n) => {
                let p = buf[..n].to_vec();
                self.got += 1;
                self.note(&p);
                Some(p)
            }
            Err(_) => None,
        }
    }

    fn note(&mut self, p: &[u8]) {
        if !check(p) {
            self.bad += 1;
        }
        let Some((v, proto, at, len)) = parse(p) else { return };
        if proto == 1 || proto == 58 {
            self.seen_icmp.push(p.to_vec());
        }
        if proto == 44 || (v == 4 && (u16::from_be_bytes([p[6], p[7]]) & 0x3fff) != 0) {
            self.seen_frag.push(p.to_vec());
        }
        if proto == 6 && len >= 20 {
            let f = p[at + 13];
            if f & 0x12 == 0x12 {
                self.syn_acks += 1;
            }
            if f & 4 != 0 {
                self.rsts += 1;
            }
            let seq = u32::from_be_bytes(p[at + 4..at + 8].try_into().unwrap());
            let body = len.saturating_sub((p[at + 12] >> 4) as usize * 4) as u32;
            if body > 0 {
                self.data_segs += 1;
                let end = seq.wrapping_add(body);
                match self.high {
                    Some(h) if (end.wrapping_sub(h) as i32) <= 0 && h.wrapping_sub(end) < 1 << 24 => self.again += 1,
                    _ => self.high = Some(end),
                }
                if let Some(t) = self.last_data {
                    if t.elapsed().as_millis() > 30 {
                        self.gaps.push(t.elapsed().as_millis());
                    }
                }
                self.last_data = Some(std::time::Instant::now());
            }
            if seq > 0xfff0_0000 {
                self.min_seq_high = true;
            }
            if self.min_seq_high && seq < 0x1000_0000 {
                self.wrapped = true;
            }
        }
    }

    // smoltcp numbers from where it likes; on the wire it starts just below 2^32.
    fn shift_out(&mut self, p: &mut Vec<u8>) {
        let Some(target) = self.shift else { return };
        let Some((_, 6, at, len)) = parse(p) else { return };
        if len < 20 {
            return;
        }
        let seq = u32::from_be_bytes(p[at + 4..at + 8].try_into().unwrap());
        if p[at + 13] & 2 != 0 {
            self.off = Some(target.wrapping_sub(seq));
        }
        let off = self.off.unwrap_or(0);
        p[at + 4..at + 8].copy_from_slice(&seq.wrapping_add(off).to_be_bytes());
        fix(p);
    }

    fn shift_in(&mut self, p: &mut Vec<u8>) {
        if self.shift.is_none() {
            return;
        }
        let Some((_, 6, at, len)) = parse(p) else { return };
        if len < 20 || p[at + 13] & 16 == 0 || !check(p) {
            return;
        }
        let ack = u32::from_be_bytes(p[at + 8..at + 12].try_into().unwrap());
        let off = self.off.unwrap_or(0);
        p[at + 8..at + 12].copy_from_slice(&ack.wrapping_sub(off).to_be_bytes());
        fix(p);
    }

    fn outgoing(&mut self, mut p: Vec<u8>) {
        self.shift_out(&mut p);
        if self.fault > 0 {
            let r = self.rng.below(100);
            if r < self.fault {
                self.dropped += 1;
                return;
            }
            if r < 2 * self.fault {
                self.raw_send(&p);
            } else if r < 3 * self.fault && self.held_out.is_none() {
                self.held_out = Some(p);
                return;
            }
        }
        self.raw_send(&p);
        if let Some(h) = self.held_out.take() {
            self.raw_send(&h);
        }
    }

    fn incoming(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(mut p) = self.ready.pop_front() {
                self.shift_in(&mut p);
                return Some(p);
            }
            let p = self.raw_recv()?;
            if self.fault > 0 {
                let r = self.rng.below(100);
                if r < self.fault {
                    self.dropped += 1;
                    continue;
                }
                if r < 2 * self.fault {
                    self.ready.push_back(p.clone());
                } else if r < 3 * self.fault && self.held_in.is_none() {
                    self.held_in = Some(p);
                    continue;
                }
            }
            self.ready.push_back(p);
            if let Some(h) = self.held_in.take() {
                self.ready.push_back(h);
            }
        }
    }

    /// Lets held packets go when nothing else comes to push them.
    pub fn release_held(&mut self) {
        if let Some(h) = self.held_in.take() {
            self.ready.push_back(h);
        }
        if let Some(h) = self.held_out.take() {
            self.raw_send(&h);
        }
    }

    pub fn wait(&mut self, ms: i32) -> bool {
        if !self.ready.is_empty() {
            return true;
        }
        let mut fd = PollFd { fd: self.sock.as_raw_socket() as usize, events: 0x300, revents: 0 };
        unsafe { WSAPoll(&mut fd, 1, ms) > 0 }
    }
}

pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut Link);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl<'a> TxToken for Tx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut p = vec![0u8; len];
        let r = f(&mut p);
        self.0.outgoing(p);
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _t: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.budget == 0 {
            return None;
        }
        let p = self.incoming()?;
        self.budget -= 1;
        Some((Rx(p), Tx(self)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<Tx<'_>> {
        Some(Tx(self))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1420;
        c
    }
}
