// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// One thing at a time, with packets made by hand: what is said to the caller and
// when, what goes out, and that nothing is left.
use crate::far::{v4, v6, Addr, Far};
use crate::net::*;
use crate::rt::mem;
use crate::sim::{client, server};
use crate::verify;

pub struct Hand { pub f: Far, pub t: i64, pub base: usize }
#[derive(Clone)]
pub struct Con { pub c: i64, pub to: Addr, pub me: u16, pub port: u16, pub iss: u32, pub irs: u32, pub win: u16 }

type R = Result<(), String>;
macro_rules! want { ($c:expr, $($a:tt)*) => { if !$c { return Err(format!($($a)*)) } } }

impl Hand {
    pub fn new(mtu: usize) -> Hand {
        mem().reset(7);
        Hand::more(mtu)
    }
    pub fn more(mtu: usize) -> Hand {
        let f = Far::new(Some(client(false)), Some(client(true)), mtu);
        Hand { f, t: 5_000_000, base: mem().used }
    }
    // All packets of the next `ms`, each with its time.
    pub fn go(&mut self, ms: i64) -> Vec<(i64, Vec<u8>)> {
        let end = self.t + ms;
        let mut v = vec![];
        loop {
            while let Some(p) = self.f.output(self.t) { v.push((self.t, p)) }
            let d = self.f.due(self.t);
            assert!(d > 0, "nothing to send, but due at once");
            if self.t >= end { break }
            self.t = (self.t + d).min(end);
        }
        v
    }
    pub fn segs(&mut self, ms: i64) -> Vec<(i64, Seg)> { self.go(ms).iter().filter_map(|(t, p)| tcp(p).map(|s| { assert!(fine(p), "a wrong checksum"); (*t, s) })).collect() }
    pub fn give(&mut self, p: &[u8]) { self.f.input(p, self.t) }
    pub fn changed(&self) -> Vec<i64> { let mut v = vec![]; loop { let c = self.f.changed(); if c == 0 { return v } v.push(c) } }
    pub fn check(&self) -> R { verify::all(&self.f, self.base) }
    // far_tcp and its SYN.
    pub fn call(&mut self, to: Addr, port: u16) -> Result<(Con, Seg), String> {
        let c = self.f.tcp(&to, port, self.t);
        want!(c > 0, "far_tcp gave {c}");
        let v = self.segs(0);
        let s = v.iter().find(|s| s.1.dport == port && s.1.flags == SYN).ok_or("no SYN")?.1.clone();
        Ok((Con { c, to, me: s.sport, port, iss: s.seq, irs: 0xfffffff0, win: 65535 }, s))
    }
    pub fn open(&mut self, six: bool, port: u16, win: u16, opts: &[u8]) -> Result<Con, String> {
        let (mut k, _) = self.call(server(six), port)?;
        k.win = win;
        self.t += 40;
        self.give(&k.make(SYN | ACK, -1, 0, win, opts, &[]));
        want!(self.f.state(k.c) == 2, "state {} after SYN and ACK", self.f.state(k.c));
        let v = self.segs(0);
        want!(v.len() == 1 && v[0].1.flags == ACK && v[0].1.ack == k.irs.wrapping_add(1), "{v:?} after SYN and ACK");
        // the window of a SYN is never scaled
        if win > 0 { self.give(&k.make(ACK, 0, 0, win, &[], &[])) }
        self.changed();
        self.check()?;
        Ok(k)
    }
    pub fn read(&mut self, k: &Con) -> Vec<u8> {
        let mut v = vec![];
        while let Some((p, n)) = self.f.ready(k.c) {
            v.extend_from_slice(unsafe { std::slice::from_raw_parts(p as *const u8, n) });
            self.f.take(k.c, n, self.t);
        }
        v
    }
    pub fn write(&mut self, k: &Con, b: &[u8]) -> usize {
        let mut at = 0;
        while at < b.len() {
            let Some((p, n)) = self.f.room(k.c) else { break };
            let n = n.min(b.len() - at);
            unsafe { std::ptr::copy_nonoverlapping(b[at..].as_ptr(), p as *mut u8, n) }
            self.f.put(k.c, n, self.t);
            at += n;
        }
        at
    }
    pub fn end(self) -> R {
        self.check()?;
        self.f.free();
        want!(mem().live() == 0, "{} blocks never given back", mem().live());
        Ok(())
    }
}
impl Con {
    // seq and ack as numbers in the streams, the first byte is 0
    pub fn make(&self, flags: u8, seq: i64, ack: i64, win: u16, opts: &[u8], data: &[u8]) -> Vec<u8> {
        let me = client(self.to[..10] != [0; 10]);
        tcp_packet(&self.to, &me, &T { sport: self.port, dport: self.me, seq: self.irs.wrapping_add(1).wrapping_add(seq as u32), ack: if flags & ACK != 0 { self.iss.wrapping_add(1).wrapping_add(ack as u32) } else { 0 }, flags, win, opts: opts.to_vec(), data: data.to_vec() })
    }
    pub fn seq(&self, s: &Seg) -> i64 { s.seq.wrapping_sub(self.iss).wrapping_sub(1) as i32 as i64 }
    pub fn ack(&self, s: &Seg) -> i64 { s.ack.wrapping_sub(self.irs).wrapping_sub(1) as i32 as i64 }
}
// mss 1380, SACK, scale 7
pub const OPTS: &[u8] = &[2, 4, 5, 100, 4, 2, 1, 3, 3, 7];
pub const OLD: &[u8] = &[2, 4, 5, 100]; // no SACK, no scale

fn about(p: &[u8], kind: u8, code: u8, word: u32) -> Vec<u8> { icmp(p, None, kind, code, word).unwrap() }

fn refused() -> R {
    for six in [false, true] {
        let mut h = Hand::new(1420);
        let (k, s) = h.call(server(six), 443)?;
        want!(s.win == 65535 && s.mss == Some(if six { 1360 } else { 1380 }) && s.scale == Some(8) && s.sack_ok && s.sport >= 16384, "SYN {s:?}");
        h.t += 30;
        h.give(&k.make(RST, 0, 0, 0, &[], &[]));
        h.give(&k.make(RST | ACK, -1, 1, 0, &[], &[]));
        h.give(&k.make(RST | ACK, -1, -1, 0, &[], &[]));
        want!(h.f.state(k.c) == 1, "a reset with a wrong number counted");
        h.give(&k.make(RST | ACK, -1, 0, 0, &[], &[]));
        want!(h.f.state(k.c) == 5 && h.f.why(k.c) == 1, "state {} why {}", h.f.state(k.c), h.f.why(k.c));
        want!(h.changed() == [k.c], "not told");
        want!(h.go(60_000).is_empty(), "still sends");
        h.f.close(k.c, h.t);
        want!(h.f.count(0) == 0, "still there");
        h.end()?;
    }
    Ok(())
}

fn unreachable() -> R {
    for six in [false, true] {
        let mut h = Hand::new(1420);
        let c = h.f.tcp(&server(six), 443, h.t);
        let syn = h.go(0)[0].1.clone();
        let l = if six { 40 } else { 20 };
        // about somebody else, or something that was never sent
        for (at, v) in [(l + 1, 1u8), (l + 3, 1), (l + 7, 1)] {
            let mut q = syn.clone();
            q[at] ^= v;
            h.give(&about(&q, if six { 1 } else { 3 }, 1, 0));
        }
        let mut bad = about(&syn, if six { 1 } else { 3 }, 1, 0);
        let n = bad.len();
        bad[n - 1] ^= 1;
        h.give(&bad);
        want!(h.f.state(c) == 1, "a false report counted");
        h.give(&about(&syn, if six { 1 } else { 3 }, 1, 0));
        want!(h.f.state(c) == 5 && h.f.why(c) == 2, "state {} why {}", h.f.state(c), h.f.why(c));
        h.f.close(c, h.t);
        // an open connection stays
        let k = h.open(six, 80, 1000, OPTS)?;
        h.write(&k, &[7; 100]);
        let d = h.go(0)[0].1.clone();
        h.give(&about(&d, if six { 1 } else { 3 }, 1, 0));
        want!(h.f.state(k.c) == 2, "an open connection broke through ICMP");
        h.end()?;
    }
    Ok(())
}

fn silent() -> R {
    let mut h = Hand::new(1420);
    let c = h.f.tcp(&server(false), 443, h.t);
    let t0 = h.t;
    let v: Vec<i64> = h.segs(60_000).iter().map(|(t, s)| { assert!(s.flags == SYN); t - t0 }).collect();
    want!(v == [0, 1000, 3000, 7000, 15000, 23000], "SYNs at {v:?}");
    want!(h.f.state(c) == 5 && h.f.why(c) == 3, "state {} why {}", h.f.state(c), h.f.why(c));
    let c = h.f.tcp(&server(false), 443, h.t);
    h.go(30_900);
    want!(h.f.state(c) == 1, "given up too early");
    h.go(200);
    want!(h.f.state(c) == 5, "not given up after 31 s");
    h.end()
}

fn reset() -> R {
    for early in [false, true] {
        let mut h = Hand::new(1420);
        let k = h.open(false, 443, 1000, OPTS)?;
        h.give(&k.make(ACK, 0, 0, 1000, &[], &[1; 500]));
        if early { h.give(&k.make(ACK, 1000, 0, 1000, &[], &[1; 500])) }
        h.go(0);
        // RFC 5961: only the exact number counts, others in the window are asked about
        h.t += 1000;
        h.give(&k.make(RST, 900, 0, 0, &[], &[]));
        h.give(&k.make(RST, 901, 0, 0, &[], &[]));
        let v = h.segs(100);
        want!(h.f.state(k.c) == 2 && v.len() == 1 && v[0].1.flags == ACK && k.ack(&v[0].1) == 500, "reset in the window: {v:?}");
        h.t += 1000;
        for s in [-1, 499, 5_000_000, -2_000_000_000] { h.give(&k.make(RST, s, 0, 0, &[], &[])) }
        want!(h.f.state(k.c) == 2 && h.go(100).is_empty(), "reset outside of the window answered");
        // and a SYN
        h.t += 1000;
        for s in [0, 500, 900, 70_000] { h.give(&k.make(SYN, s, 0, 0, OPTS, &[])); h.give(&k.make(SYN | ACK, s, 0, 0, OPTS, &[])) }
        let v = h.segs(100);
        want!(h.f.state(k.c) == 2 && v.len() == 1, "SYN: {v:?}");
        h.give(&k.make(RST, if early { 1500 } else { 500 }, 0, 0, &[], &[]));
        want!(h.f.state(k.c) == 5 && h.f.why(k.c) == 4, "state {} why {}", h.f.state(k.c), h.f.why(k.c));
        want!(h.read(&k) == [1; 500], "what came before is gone");
        h.f.close(k.c, h.t);
        want!(h.f.count(2) == 0, "{} bytes left", h.f.count(2));
        h.end()?;
    }
    Ok(())
}

fn address() -> R {
    let mut h = Hand::new(1420);
    let a = h.open(false, 1, 1000, OPTS)?;
    let b = h.open(true, 1, 1000, OPTS)?;
    let c = h.f.tcp(&server(false), 5, h.t);
    let u = h.f.udp();
    h.f.udp_send(u, &server(false), 53, b"old", h.t);
    h.f.net(Some(client(false)), Some(client(true)), 1420);
    want!([a.c, b.c, c].map(|c| h.f.state(c)) == [2, 2, 1], "the same addresses broke something");
    h.f.net(Some(v4(10, 7, 0, 99)), Some(client(true)), 1420);
    want!([a.c, b.c, c].map(|c| h.f.state(c)) == [5, 2, 5] && h.f.why(a.c) == 5 && h.f.why(c) == 5, "after a new IPv4 address");
    let mut v = h.changed();
    v.sort();
    want!(v == [a.c, c], "told {v:?}");
    for (_, p) in h.go(0) { want!(ends(&p).unwrap().1 != &client(false)[12..], "still sends from the old address") }
    h.f.udp_send(u, &server(false), 53, b"new", h.t);
    let v = h.go(0);
    want!(v.len() == 1 && ends(&v[0].1).unwrap().1 == [10, 7, 0, 99], "UDP after the change");
    h.f.net(None, None, 1420);
    want!(h.f.state(b.c) == 5 && h.f.why(b.c) == 5, "without an address");
    want!(h.f.tcp(&server(false), 5, h.t) == -1 && h.f.tcp(&server(true), 5, h.t) == -1, "opens without an address");
    want!(!h.f.udp_send(u, &server(false), 53, b"x", h.t) && !h.f.udp_send(u, &server(true), 53, b"x", h.t), "sends without an address");
    // nobody can be reached there
    h.f.net(Some(client(false)), Some(client(true)), 1420);
    for a in [[0; 16], v4(0, 0, 0, 0), v4(127, 0, 0, 1), v4(224, 0, 0, 1), v4(255, 255, 255, 255), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]] { want!(h.f.tcp(&a, 5, h.t) == -1, "opens to {a:?}") }
    let mut a = v6(1);
    for s in [0xff, 0xfe] { a[0] = s; a[1] = 0x80; want!(h.f.tcp(&a, 5, h.t) == -1, "opens to {a:?}") }
    want!(h.f.tcp(&server(false), 0, h.t) == -1, "opens to port 0");
    h.f.net(None, Some(client(true)), 1279);
    want!(h.f.tcp(&server(true), 5, h.t) == -1, "IPv6 below 1280 bytes");
    h.end()
}

fn full() -> R {
    let mut h = Hand::new(1420);
    let mut v = vec![];
    for i in 0..2048 { let c = h.f.tcp(&server(i & 1 == 1), 443, h.t); want!(c > 0, "number {i}: {c}"); v.push(c) }
    want!(h.f.tcp(&server(false), 443, h.t) == 0, "one more than the table holds");
    let mut ports: Vec<u16> = h.segs(0).iter().map(|s| s.1.sport).collect();
    ports.sort();
    ports.dedup();
    want!(ports.len() == 2048, "{} ports", ports.len());
    h.check()?;
    h.f.close(v[77], h.t);
    let c = h.f.tcp(&server(false), 443, h.t);
    want!(c > 0 && c != v[77] && h.f.state(v[77]) == 5 && h.f.state(c) == 1, "a place that was given back");
    // the old number means nothing
    h.f.close(v[77], h.t);
    h.f.finish(v[77], h.t);
    h.f.put(v[77], 100, h.t);
    want!(h.f.state(c) == 1 && h.f.count(0) == 2048, "an old number worked");
    for c in &v { h.f.close(*c, h.t) }
    h.f.close(c, h.t);
    want!(h.f.count(0) == 0 && h.f.count(2) == 0, "{} left, {} bytes", h.f.count(0), h.f.count(2));
    // resting ones make room
    let mut old = vec![];
    for i in 0..2048u32 {
        let k = h.open(false, 1000 + i as u16, 1000, OPTS)?;
        h.f.finish(k.c, h.t);
        h.go(0);
        h.give(&k.make(ACK, 0, 1, 1000, &[], &[]));
        h.give(&k.make(ACK | FIN, 0, 1, 1000, &[], &[]));
        want!(h.f.state(k.c) == 4, "state {} after both ends", h.f.state(k.c));
        h.f.close(k.c, h.t);
        h.go(0);
        old.push(k);
    }
    let n = h.f.count(0);
    want!(n > 60, "only {n} rest");
    h.go(20_000);
    want!(h.f.count(0) == 0, "{} still rest", h.f.count(0));
    h.end()
}

fn resting() -> R {
    let mut h = Hand::new(1420);
    // the table full of resting ones: all closed within a moment
    let mut all = vec![];
    for i in 0..2048u32 { let (k, _) = h.call(server(false), 1000 + i as u16)?; all.push(k) }
    h.t += 40;
    for k in &all {
        h.give(&k.make(SYN | ACK, -1, 0, 1000, OPTS, &[]));
        h.f.finish(k.c, h.t);
    }
    h.go(5);
    for k in &all {
        h.give(&k.make(ACK | FIN, 0, 1, 1000, &[], &[]));
        want!(h.f.state(k.c) == 4, "state {}", h.f.state(k.c));
        h.f.close(k.c, h.t);
    }
    let v = h.segs(5);
    want!(v.len() == 2048 && v.iter().all(|s| s.1.flags == ACK), "{} answers to their ends", v.len());
    want!(h.f.count(0) == 2048, "{} rest", h.f.count(0));
    h.check()?;
    // their last packet again
    h.t += 300;
    h.give(&all[2000].make(ACK | FIN, 0, 1, 1000, &[], &[]));
    let v = h.segs(5);
    want!(v.len() == 1 && all[2000].ack(&v[0].1) == 1, "their end again: {v:?}");
    let c = h.f.tcp(&server(false), 443, h.t);
    want!(c > 0, "no place although all only rest");
    h.f.close(c, h.t);
    h.go(20_000);
    want!(h.f.count(0) == 0, "{} still rest", h.f.count(0));
    h.end()
}

fn closed_window() -> R {
    for answer in [true, false] {
        let mut h = Hand::new(1420);
        let k = h.open(false, 443, 0, OPTS)?;
        let t0 = h.t;
        let data: Vec<u8> = (0..5000).map(|i| i as u8).collect();
        want!(h.write(&k, &data) == 5000, "no room");
        let mut asked = vec![];
        while h.t < t0 + 600_000 && h.f.state(k.c) == 2 {
            for (t, s) in h.segs(20) {
                want!(s.len == 0 && k.seq(&s) == -1, "sent into a closed window: {s:?}");
                asked.push(t - t0);
                if answer { h.give(&k.make(ACK, 0, 0, 0, &[], &[])) }
            }
        }
        if answer {
            want!(h.f.state(k.c) == 2, "broken although they answer");
            want!(asked.len() >= 60 && asked.len() <= 120, "asked {} times in ten minutes", asked.len());
            want!(asked[0] < 1000 && asked.windows(2).all(|w| w[1] - w[0] <= 8100), "asked at {asked:?}");
            h.give(&k.make(ACK, 0, 0, 100, &[], &[]));
            let n: usize = h.segs(0).iter().map(|s| s.1.len).sum();
            want!(n == 5000, "after it opened: {n} bytes");
        } else {
            let end = h.t - t0;
            want!(h.f.state(k.c) == 5 && h.f.why(k.c) == 3 && (95_000..115_000).contains(&end), "state {} why {} after {end} ms", h.f.state(k.c), h.f.why(k.c));
        }
        h.end()?;
    }
    Ok(())
}

// A window of a few bytes: small segments only when nothing better comes.
fn small_window() -> R {
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 10, OLD)?;
    let data = vec![9; 300];
    h.write(&k, &data);
    let mut got = 0i64;
    let mut n = 0;
    let t0 = h.t;
    while got < 300 && h.t < t0 + 60_000 {
        for (_, s) in h.segs(10) {
            if s.len > 0 { want!(k.seq(&s) == got && s.len <= 10, "{s:?} at {got}"); got += s.len as i64; n += 1 }
            h.give(&k.make(ACK, 0, got, 10, &[], &[]));
        }
    }
    want!(got == 300 && n == 30, "{got} bytes in {n} segments after {} ms", h.t - t0);
    h.end()
}

fn keepalive() -> R {
    for answer in [true, false] {
        let mut h = Hand::new(1420);
        let k = h.open(true, 443, 100, OPTS)?;
        let t0 = h.t;
        let mut at = vec![];
        while h.t < t0 + 600_000 && h.f.state(k.c) == 2 {
            for (t, s) in h.segs(50) {
                want!(s.flags == ACK && s.len == 0 && k.seq(&s) == -1, "{s:?}");
                at.push((t - t0) / 1000);
                if answer { h.give(&k.make(ACK, 0, 0, 100, &[], &[])) }
            }
        }
        if answer { want!(h.f.state(k.c) == 2 && at.len() == 8, "asked at {at:?} s") }
        else { want!(at == [75, 90, 105, 120, 135] && h.f.why(k.c) == 3 && (h.t - t0) / 1000 == 150, "asked at {at:?} s, given up at {} s", (h.t - t0) / 1000) }
        h.end()?;
    }
    // and we answer theirs
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 100, OPTS)?;
    for data in [&[][..], &[0u8][..]] {
        h.t += 40_000;
        h.go(0);
        h.give(&k.make(ACK, -1, 0, 100, &[], data));
        let v = h.segs(1);
        want!(v.len() == 1 && k.ack(&v[0].1) == 0 && v[0].1.len == 0, "their sign of life: {v:?}");
    }
    h.end()
}

fn sleep() -> R {
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 1000, OPTS)?;
    let (calling, _) = h.call(server(false), 444)?;
    h.write(&k, &[5; 3000]);
    want!(h.segs(0).iter().map(|s| s.1.len).sum::<usize>() == 3000, "not sent");
    h.t += 8 * 3600 * 1000;
    let v = h.segs(300);
    want!(h.f.state(k.c) == 2 && h.f.state(calling.c) == 1, "broken by a sleep: {} {}", h.f.state(k.c), h.f.state(calling.c));
    want!(v.iter().any(|s| s.1.dport == 443 && k.seq(&s.1) == 0) && v.iter().any(|s| s.1.dport == 444 && s.1.flags == SYN), "does not try again: {v:?}");
    h.give(&k.make(ACK, 0, 3000, 1000, &[], &[1; 10]));
    want!(h.read(&k) == [1; 10], "nothing arrives");
    h.go(50);
    // An answer that lay there while we slept says nothing about the way.
    h.write(&k, &[5; 3000]);
    h.go(0);
    h.t += 8 * 3600 * 1000;
    h.give(&k.make(ACK, 10, 6000, 1000, &[], &[]));
    h.go(0);
    want!(h.write(&k, &[5; 14_000]) == 14_000, "no room");
    let v = h.segs(100);
    let n: usize = v.iter().map(|s| s.1.len).sum();
    want!(n >= 5000, "only {n} of 14000 bytes in 100 ms after a sleep");
    h.end()
}

// The path takes less than our own line.
fn size() -> R {
    for six in [false, true] {
        let mut h = Hand::new(1420);
        let k = h.open(six, 443, 1000, OPTS)?;
        let head = if six { 60 } else { 40 };
        h.write(&k, &[3; 9000]);
        let v = h.go(0);
        want!(v[0].1.len() == 1420, "first packet {} bytes", v[0].1.len());
        // it must be about something under way
        let mut old = v[0].1.clone();
        let l = if six { 40 } else { 20 };
        old[l + 4] ^= 0x40;
        h.give(&about(&old, if six { 2 } else { 3 }, if six { 0 } else { 4 }, 1300));
        want!(h.go(0).is_empty(), "a false size counted");
        h.give(&about(&v[0].1, if six { 2 } else { 3 }, if six { 0 } else { 4 }, 1300));
        let w = h.segs(0);
        want!(!w.is_empty() && k.seq(&w[0].1) == 0 && w[0].1.len == 1300 - head, "after 1300: {w:?}");
        // larger again, and impossible values
        h.give(&about(&v[0].1, if six { 2 } else { 3 }, if six { 0 } else { 4 }, 1400));
        want!(h.go(0).is_empty(), "a larger size counted");
        h.give(&about(&v[0].1, if six { 2 } else { 3 }, if six { 0 } else { 4 }, 10));
        let w = h.segs(40);
        let least = if six { 1280 } else { 1280 };
        want!(!w.is_empty() && w[0].1.len == least - head, "after 10: {}", w[0].1.len);
        h.check()?;
        // the next connection to the same address knows
        let k2 = h.open(six, 444, 1000, OPTS)?;
        h.write(&k2, &[3; 3000]);
        let w = h.segs(0);
        want!(w.iter().filter(|s| s.1.dport == 444).map(|s| s.1.len).max() == Some(least - head), "the next connection: {w:?}");
        // ten minutes later nobody remembers
        h.t += 601_000;
        h.go(0);
        let k3 = h.open(six, 445, 1000, OPTS)?;
        h.write(&k3, &[3; 3000]);
        want!(h.segs(0).iter().filter(|s| s.1.dport == 445).map(|s| s.1.len).max() == Some(1420 - head), "remembered for ever");
        // our own line gets narrower: nothing larger comes out, not even what is ready
        let u = h.f.udp();
        h.f.udp_send(u, &server(six), 9, &[1; 1300], h.t);
        h.f.net(Some(client(false)), Some(client(true)), 1300);
        for (_, p) in h.go(300) { want!(p.len() <= 1300, "{} bytes after the line became 1300", p.len()) }
        h.end()?;
    }
    Ok(())
}

fn udp() -> R {
    for six in [false, true] {
        let mut h = Hand::new(1420);
        let (s, me) = (server(six), client(six));
        let head = if six { 48 } else { 28 };
        let u = h.f.udp();
        want!(u > 0 && h.f.udp_next(u).is_none(), "flow {u}");
        want!(h.f.udp_send(u, &s, 53, b"hello", h.t), "not taken");
        let v = h.go(0);
        want!(v.len() == 1 && fine(&v[0].1) && v[0].1.len() == head + 5 && &v[0].1[head..] == b"hello" && u16be(&v[0].1, head - 6) == 53, "{v:?}");
        let mine = u16be(&v[0].1, head - 8);
        // only who was asked may answer
        let mut other = s;
        other[15] ^= 1;
        h.give(&udp_packet(&other, 53, &me, mine, b"no"));
        h.give(&udp_packet(&s, 54, &me, mine, b"no"));
        h.give(&udp_packet(&s, 53, &me, mine ^ 1, b"no"));
        let mut bad = udp_packet(&s, 53, &me, mine, b"no");
        let n = bad.len();
        bad[n - 1] ^= 1;
        h.give(&bad);
        want!(h.f.udp_next(u).is_none() && h.changed().is_empty(), "a stranger got through");
        h.give(&udp_packet(&s, 53, &me, mine, b"one"));
        h.give(&udp_packet(&s, 53, &me, mine, b""));
        h.give(&udp_packet(&s, 53, &me, mine, b"three"));
        want!(h.changed() == [-u], "not told");
        for w in [&b"one"[..], b"", b"three"] {
            let g = h.f.udp_next(u);
            want!(g == Some((w.to_vec(), s, 53)), "{g:?}");
            h.f.udp_take(u);
        }
        want!(h.f.udp_next(u).is_none(), "one more");
        h.changed();
        h.check()?;
        // large ones in pieces, both ways, in any order
        for n in [1420 - head, 1420 - head + 1, 3000, 9000, 65507 - if six { 20 } else { 0 }] {
            let d: Vec<u8> = (0..n).map(|i| (i * 7 + i / 251) as u8).collect();
            want!(h.f.udp_send(u, &s, 53, &d, h.t), "{n} bytes not taken");
            let v: Vec<Vec<u8>> = h.go(0).into_iter().map(|x| x.1).collect();
            want!(v.iter().all(|p| p.len() <= 1420) && (v.len() > 1) == (n > 1420 - head), "{n} bytes in {} packets", v.len());
            let w = join(&v).ok_or(format!("{n} bytes do not join"))?;
            want!(fine(&w) && w[head..] == d[..], "{n} bytes: wrong");
            let mut back = cut(&udp_packet(&s, 53, &me, mine, &d), 1420, n as u32);
            back.reverse();
            if back.len() > 2 { let b = back[1].clone(); back.push(b) }
            let k = back.len() / 2;
            back.rotate_left(k);
            for p in &back { h.give(p) }
            want!(h.f.udp_next(u) == Some((d, s, 53)), "{n} bytes back");
            h.f.udp_take(u);
        }
        want!(!h.f.udp_send(u, &s, 53, &vec![0; 65508], h.t) && !h.f.udp_send(u, &s, 0, b"x", h.t) && !h.f.udp_send(u, &[0; 16], 5, b"x", h.t), "impossible ones taken");
        // pieces that overlap, or one that never comes
        let d = vec![1; 4000];
        let p = cut(&udp_packet(&s, 53, &me, mine, &d), 1420, 99);
        let q = cut(&udp_packet(&s, 53, &me, mine, &d), 1000, 99);
        for x in [&p[0], &q[1], &p[1], &p[2]] { h.give(x) }
        want!(h.f.udp_next(u).is_none(), "overlapping pieces joined");
        h.give(&p[1]);
        h.t += 16_000;
        h.go(0);
        h.give(&p[0]);
        want!(h.f.udp_next(u).is_none(), "pieces 16 s apart joined");
        // a flood waits at most half a megabyte
        for _ in 0..3000 { h.give(&udp_packet(&s, 53, &me, mine, &[1; 1000])) }
        want!(h.f.count(2) < 600_000 && h.f.count(9) > 2000, "{} bytes wait, {} dropped", h.f.count(2), h.f.count(9));
        h.check()?;
        h.changed();
        let mut n = 0;
        while h.f.udp_next(u).is_some() { h.f.udp_take(u); n += 1 }
        want!(n > 300 && n < 1000, "{n} of the flood");
        // many receivers: the oldest is forgotten
        for i in 0..300u16 { want!(h.f.udp_send(u, &s, 1000 + i, b"x", h.t), "receiver {i}"); }
        h.go(0);
        h.give(&udp_packet(&s, 53, &me, mine, b"old"));
        want!(h.f.udp_next(u).is_none(), "the oldest of 301 is still known");
        for i in [299u16, 100] { h.give(&udp_packet(&s, 1000 + i, &me, mine, b"new")); want!(h.f.udp_next(u).is_some(), "receiver {i} forgotten"); h.f.udp_take(u) }
        // what waits for the way out has a limit too
        let mut n = 0;
        while h.f.udp_send(u, &s, 53, &[1; 1300], h.t) { n += 1; want!(n < 5000, "no end") }
        want!(n > 300, "only {n} wait");
        h.f.udp_close(u);
        want!(h.f.udp_next(u).is_none() && !h.f.udp_send(u, &s, 53, b"x", h.t) && h.f.count(1) == 0, "after its end");
        h.f.udp_close(u);
        h.changed();
        h.go(0);
        h.give(&udp_packet(&s, 53, &me, mine, b"late"));
        want!(h.f.count(2) == 0, "{} bytes left", h.f.count(2));
        // the table
        let v: Vec<i64> = (0..512).map(|_| h.f.udp()).collect();
        want!(v.iter().all(|u| *u > 0) && h.f.udp() == 0, "512 flows");
        h.f.udp_close(v[5]);
        let w = h.f.udp();
        want!(w > 0 && w != v[5], "a flow that was given back");
        h.end()?;
    }
    Ok(())
}

// Data that makes no sense, and what lies in the caller's hands stays as it is.
fn liars() -> R {
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 100, OPTS)?;
    h.give(&k.make(ACK, 0, 0, 100, &[], &[1; 1000]));
    let (p, n) = h.f.ready(k.c).ok_or("nothing there")?;
    want!(n == 1000, "{n} bytes");
    let place = || unsafe { std::slice::from_raw_parts(p as *const u8, 1000) };
    h.give(&k.make(ACK, 0, 0, 100, &[], &[2; 1000]));
    h.give(&k.make(ACK, 500, 0, 100, &[], &[3; 1000]));
    want!(place() == [1; 1000], "the place changed under the reader");
    h.f.take(k.c, 1000, h.t);
    want!(h.read(&k) == [3; 500], "overlap");
    // an answer to what was never sent, or long ago
    h.t += 1000;
    h.go(1000);
    for a in [1, 5000, 2_000_000_000, -100_000, -2_000_000_000] { h.give(&k.make(ACK, 1500, a, 100, &[], &[4; 10])) }
    let v = h.segs(1);
    want!(h.f.ready(k.c).is_none() && v.len() == 1, "answers to what was never sent: {v:?}");
    // beyond what we allow
    h.t += 1000;
    h.give(&k.make(ACK, 1_600_000, 0, 100, &[], &[4; 10]));
    h.give(&k.make(ACK, 1500, 0, 100, &[], &[5; 10]));
    want!(h.read(&k) == [5; 10], "after bytes beyond the window");
    // an end, and more behind it
    h.give(&k.make(ACK | FIN, 1520, 0, 100, &[], &[6; 10]));
    h.give(&k.make(ACK, 1530, 0, 100, &[], &[7; 10]));
    h.give(&k.make(ACK, 1510, 0, 100, &[], &[6; 10]));
    want!(h.read(&k) == [6; 20] && h.f.state(k.c) == 3, "the end came early");
    h.check()?;
    // their window shrinks below what is under way
    h.write(&k, &[1; 9000]);
    h.go(0);
    h.give(&k.make(ACK, 1531, 1380, 0, &[], &[]));
    h.go(3000);
    h.check()?;
    h.give(&k.make(ACK, 1531, 9000, 100, &[], &[]));
    h.f.finish(k.c, h.t);
    let v = h.segs(0);
    want!(v.len() == 1 && v[0].1.flags & FIN != 0, "no end of ours: {v:?}");
    h.give(&k.make(ACK, 1531, 9001, 100, &[], &[]));
    want!(h.f.state(k.c) == 4, "state {}", h.f.state(k.c));
    h.f.close(k.c, h.t);
    h.go(20_000);
    want!(h.f.count(0) == 0 && h.f.count(2) == 0, "left");
    h.end()
}

// SYN with data and an end, twice the same, crossed calls, wrong answers.
fn beginnings() -> R {
    let mut h = Hand::new(1420);
    let (k, _) = h.call(server(false), 80)?;
    h.t += 10;
    h.give(&k.make(ACK, 0, 0, 100, &[], &[1; 10]));
    h.give(&k.make(SYN | ACK, -1, 700, 100, OPTS, &[]));
    let v = h.segs(0);
    want!(h.f.state(k.c) == 1 && v.len() == 1 && v[0].1.flags == RST && k.seq(&v[0].1) == 700, "a wrong answer to our SYN: {v:?}");
    // somebody looks whether we are real: the same call right behind it, but not for ever
    for i in 0..5 {
        let v = h.segs(5);
        want!(if i < 4 { v.len() == 1 && v[0].1.flags == SYN && v[0].1.sport == k.me && v[0].1.seq == k.iss } else { v.is_empty() }, "no second call, or one too many ({i}): {v:?}");
        h.give(&k.make(SYN | ACK, -1, 700, 100, OPTS, &[]));
        let v = h.segs(0);
        want!(v.len() == 1 && v[0].1.flags == RST, "{v:?}");
    }
    h.give(&k.make(SYN | ACK | FIN, -1, 0, 100, OPTS, &[8; 100]));
    want!(h.f.state(k.c) == 3 && h.read(&k) == [8; 100], "data in the SYN: state {}", h.f.state(k.c));
    let v = h.segs(0);
    want!(k.ack(&v.last().unwrap().1) == 101, "{v:?}");
    h.f.close(k.c, h.t);
    want!(h.segs(0).iter().any(|s| s.1.flags & RST != 0), "no reset after a close");
    // the first bytes go with the answer
    let (k, _) = h.call(server(false), 81)?;
    want!(h.write(&k, &[4; 500]) == 500, "no room before it is open");
    h.f.finish(k.c, h.t);
    h.t += 10;
    h.give(&k.make(SYN | ACK, -1, 0, 1000, OPTS, &[]));
    let v = h.segs(0);
    want!(v.len() == 1 && v[0].1.len == 500 && v[0].1.flags & FIN != 0, "{v:?}");
    // both call at once
    let (mut k, _) = h.call(server(false), 82)?;
    k.irs = 77;
    h.give(&k.make(SYN, -1, 0, 100, OPTS, &[]));
    let v = h.segs(0);
    want!(h.f.state(k.c) == 1 && v.len() == 1 && v[0].1.flags == SYN | ACK && v[0].1.sack_ok, "crossed: {v:?}");
    h.give(&k.make(SYN | ACK, -1, 0, 100, OPTS, &[]));
    want!(h.f.state(k.c) == 2, "crossed: state {}", h.f.state(k.c));
    // options that lie
    for (i, o) in [&[2u8, 0][..], &[2, 1, 1], &[2, 4], &[3, 3], &[3, 40, 1], &[5, 2], &[255, 255], &[0, 2, 4, 5, 100], &[2, 4, 0, 0], &[2, 4, 0, 1, 3, 3, 255, 4, 2], &[1; 40], &[2, 4, 255, 255, 3, 3, 14, 4, 2]].iter().enumerate() {
        let (k, _) = h.call(server(false), 90 + i as u16)?;
        h.give(&k.make(SYN | ACK, -1, 0, 65535, o, &[]));
        want!(h.f.state(k.c) == 2, "options {o:?}");
        h.write(&k, &[1; 3000]);
        for (_, s) in h.segs(50) { want!(s.len <= 1380, "{} bytes", s.len) }
        h.f.close(k.c, h.t);
    }
    h.end()
}

// They still know an old connection between the same ports and answer for that one,
// some of them whatever we say: the call comes from another port at once.
fn old_connection() -> R {
    for six in [false, true] {
        let mut h = Hand::new(1420);
        let (mut k, _) = h.call(server(six), 443)?;
        want!(h.write(&k, &[4; 500]) == 500, "no room before it is open");
        let mut seen = vec![k.me];
        for i in 0..6 {
            h.t += 100;
            h.give(&k.make(ACK, 5000, 700, 100, &[], &[]));
            let v = h.segs(0);
            let resets: Vec<_> = v.iter().filter(|s| s.1.flags == RST).collect();
            want!(h.f.state(k.c) == 1 && resets.len() == 1 && resets[0].1.sport == k.me && k.seq(&resets[0].1) == 700, "no reset: {v:?}");
            if i >= 4 { want!(v.len() == 1, "calls again without end: {v:?}"); continue }
            let s = v.iter().find(|s| s.1.flags == SYN).ok_or(format!("no second call: {v:?}"))?.1.clone();
            want!(v.len() == 2 && s.dport == 443 && s.sport >= 16384 && !seen.contains(&s.sport) && s.seq != k.iss && s.sack_ok && s.scale == Some(8), "{v:?}");
            h.check()?;
            let old = k.clone();
            (k.me, k.iss) = (s.sport, s.seq);
            seen.push(k.me);
            // the right answer to the first call comes too late
            h.give(&old.make(SYN | ACK, -1, 0, 65535, OPTS, &[]));
            let v = h.segs(0);
            want!(h.f.state(k.c) == 1 && v.len() == 1 && v[0].1.flags == RST && v[0].1.sport == old.me, "{v:?}");
        }
        let v = h.segs(1000);
        want!(v.len() == 1 && v[0].1.flags == SYN && v[0].1.sport == k.me && v[0].1.seq == k.iss, "not by the clock either: {v:?}");
        h.give(&k.make(SYN | ACK, -1, 0, 65535, OPTS, &[]));
        let v = h.segs(0);
        want!(h.f.state(k.c) == 2 && v.len() == 1 && v[0].1.len == 500 && k.seq(&v[0].1) == 0, "{v:?}");
        h.f.close(k.c, h.t);
        h.end()?;
    }
    Ok(())
}

// A port rests for four minutes: somebody may remember what came from it.
fn ports() -> R {
    let mut h = Hand::new(1420);
    let mut used = vec![i64::MIN / 2; 65536];
    for i in 0..30_000 {
        let (k, _) = h.call(server(i & 1 == 1), 443)?;
        let was = used[k.me as usize];
        want!(h.t - was > 239_000, "call {i}: port {} again after {} ms", k.me, h.t - was);
        h.f.close(k.c, h.t);
        used[k.me as usize] = h.t;
        h.go(1);
    }
    h.go(240_000);
    let mut again = 0;
    for i in 0..1000 {
        let (k, _) = h.call(server(i & 1 == 1), 443)?;
        if used[k.me as usize] > 0 { again += 1 }
        h.f.close(k.c, h.t);
        h.go(0);
    }
    want!(again > 400, "only {again} of 1000 ports are used again after the rest");
    h.end()
}

// Somebody who sees nothing of ours but knows the ports calls in the server's name
// before it answers. A SYN proves nothing: only who knows our number is the server.
fn stranger() -> R {
    for how in 0..4 {
        let mut h = Hand::new(1420);
        let (k, _) = h.call(server(false), 443)?;
        let mut x = k.clone();
        x.irs = 1234;
        h.give(&x.make(SYN, -1, 0, 100, OLD, &[9; 50]));
        h.give(&x.make(RST, 0, 0, 0, &[], &[]));
        h.give(&x.make(RST | ACK, 0, 77, 0, &[], &[]));
        h.give(&x.make(ACK, 0, 88, 0, &[], &[9; 50]));
        want!(h.f.state(k.c) == 1 && h.f.ready(k.c).is_none(), "state {} through a stranger", h.f.state(k.c));
        let v = h.segs(if how == 0 { 10 } else { 1000 });
        // our own call did not arrive: it must go out again as it was
        want!(how == 0 || v.iter().skip(1).any(|s| s.1.flags == SYN), "no second SYN: {v:?}");
        if how >= 2 {
            // The server's answer got lost. What it says to our answer for the
            // stranger has our number, but its own means nothing to us yet.
            h.give(&k.make(ACK, 0, 0, 65535, &[], if how == 2 { &[] } else { &[3; 50] }));
            want!(h.f.state(k.c) == 1 && h.f.ready(k.c).is_none(), "open with the number of a stranger");
            let v = h.segs(8000);
            want!(!v.is_empty() && v.iter().all(|s| s.1.flags == SYN), "does not call again: {v:?}");
        }
        h.give(&k.make(SYN | ACK, -1, 0, 65535, OPTS, &[]));
        want!(h.f.state(k.c) == 2, "the right answer does not count: state {}", h.f.state(k.c));
        h.give(&x.make(ACK, 0, 88, 100, &[], &[9; 50]));
        h.give(&k.make(ACK, 0, 0, 65535, &[], &[3; 50]));
        want!(h.read(&k) == [3; 50], "wrong bytes");
        // with SACK and scale of the right one, not of the stranger
        h.give(&k.make(ACK, 100, 0, 65535, &[], &[3; 50]));
        let v = h.segs(1);
        want!(v.last().is_some_and(|s| s.1.sack.len() == 1 && s.1.win == 4096), "{v:?}");
        h.end()?;
    }
    Ok(())
}

// alloc gives nothing, from the k-th time on or now and then.
fn no_memory() -> R {
    for k in 1..40 {
        mem().reset(3);
        mem().fail_from = k;
        let f = unsafe { crate::far::far_new() };
        let left = mem().fail_from == 0;
        mem().fail_from = 0;
        if f == 0 { want!(mem().live() == 0, "far_new failed at {k} and left {} blocks", mem().live()); continue }
        want!(!left, "far_new gave something without memory");
        unsafe { crate::far::far_free(f) };
        want!(k > 5 && mem().live() == 0, "after far_free");
        break;
    }
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 1000, OPTS)?;
    let u = h.f.udp();
    mem().fail_from = 1;
    want!(h.f.room(k.c).is_none(), "room without memory");
    want!(!h.f.udp_send(u, &server(false), 53, b"x", h.t), "a datagram without memory");
    h.give(&k.make(ACK, 0, 0, 1000, &[], &[1; 100]));
    want!(h.f.ready(k.c).is_none(), "data without memory");
    for _ in 0..3 {
        h.go(60);
        want!(h.changed() == [k.c] && h.f.room(k.c).is_none(), "not told to try again");
    }
    mem().fail_from = 0;
    h.go(200);
    want!(h.changed().contains(&k.c), "nobody says that there is memory again");
    want!(h.write(&k, &[1; 100]) == 100, "no room afterwards");
    h.give(&k.make(ACK, 0, 0, 1000, &[], &[1; 100]));
    want!(h.read(&k) == [1; 100], "no data afterwards");
    h.end()
}

// far_free with everything in use.
fn away() -> R {
    let mut h = Hand::new(1420);
    let k = h.open(false, 443, 1000, OPTS)?;
    h.write(&k, &[1; 200_000]);
    h.go(0);
    for i in 1..40 { h.give(&k.make(ACK, i * 3000, 0, 1000, &[], &[1; 1000])) }
    h.f.room(k.c);
    h.f.ready(k.c);
    let u = h.f.udp();
    for i in 0..20 { h.f.udp_send(u, &server(false), 53 + i, &[1; 3000], h.t); }
    let p = cut(&udp_packet(&server(false), 53, &client(false), 5, &[1; 5000]), 1000, 1);
    h.give(&p[0]);
    for i in 0..100 { h.call(server(true), 5 + i)?; }
    h.end()
}

pub fn all() -> i32 {
    let list: &[(&str, fn() -> R)] = &[
        ("refused", refused), ("unreachable", unreachable), ("silent", silent), ("reset", reset), ("address", address), ("full", full), ("resting", resting),
        ("closed window", closed_window), ("small window", small_window), ("keepalive", keepalive), ("sleep", sleep), ("size", size), ("udp", udp), ("liars", liars),
        ("beginnings", beginnings), ("old connection", old_connection), ("ports", ports), ("stranger", stranger), ("no memory", no_memory), ("away", away),
    ];
    let mut bad = 0;
    for (name, f) in list {
        mem().fail_from = 0;
        let r = std::panic::catch_unwind(f).unwrap_or_else(|e| Err(format!("panic: {}", crate::said(e))));
        match r { Ok(()) => println!("ok   {name}"), Err(e) => { println!("FAILED {name}: {e}"); bad += 1 } }
    }
    println!("{} of {} cases right", list.len() - bad, list.len());
    bad as i32
}
