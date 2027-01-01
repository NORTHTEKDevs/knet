// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
use crate::link::{check, fix, parse, Rng};
use crate::peer::pat;
use crate::*;
use smoltcp::wire::IpEndpoint;

pub fn run(exe: &str, name: &str) {
    match name {
        "basic" => basic(exe),
        "segments" => segments(exe),
        "bulk" => bulk(exe),
        "many" => many(exe),
        "short" => short(exe),
        "halfclose" => halfclose(exe),
        "refused" => refused(exe),
        "slow" => slow(exe),
        "loss" => loss(exe),
        "wrap" => wrap(exe),
        "udp" => udp_case(exe),
        "fuzz" => fuzz(exe),
        "flood" => flood(exe),
        "quiet" => quiet(exe),
        "orphan" => orphan(exe),
        "udpfull" => udp_full(exe),
        _ => panic!("no such case: {name}"),
    }
}

fn octets(a: IpAddress) -> [u8; 16] {
    match a {
        IpAddress::Ipv4(v) => v.to_ipv6_mapped().octets(),
        IpAddress::Ipv6(v) => v.octets(),
    }
}

fn basic(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for to in [far4(), far6()] {
        let h = w.tcp(to, 7, 64 << 10);
        let local = w.port;
        w.connected(h);
        let data: Vec<u8> = (0..50_000).map(pat).collect();
        w.send_all(h, &data, 10);
        let got = w.recv_n(h, data.len(), 10);
        assert_eq!(got, data);
        w.sock(h).close();
        assert!(w.recv_end(h, 10).is_empty());
        w.finish(h);
        let last = *w.seen.hellos.lock().unwrap().last().unwrap();
        assert_eq!(last, (1, local, octets(to), 7), "kind, program port, address, port");
    }
    // The same program port again and again, right after it was closed.
    for i in 0..50 {
        let h = w.tcp_from(39000, far4(), 7, 4096);
        w.connected(h);
        w.send_all(h, b"again", 5);
        assert_eq!(w.recv_n(h, 5, 5), b"again", "round {i}");
        w.sock(h).close();
        w.recv_end(h, 5);
        // smoltcp has its own wait; drop it and reuse the port at once.
        w.sockets.remove(h);
    }
    // A reset from Windows breaks the inner connection.
    let h = w.tcp(far4(), 7, 4096);
    w.connected(h);
    w.send_all(h, b"x", 5);
    w.recv_n(h, 1, 5);
    let before = w.seen.resets.load(SeqCst);
    w.sock(h).abort();
    w.until(5, "inner reset", |w| w.seen.resets.load(SeqCst) == before + 1);
    // A broken inner connection resets Windows, also when the adapter is full at
    // that moment (FULL=1: one time in ten).
    for _ in 0..40 {
        let h = w.tcp(far4(), 87, 4096);
        w.connected(h);
        w.send_all(h, b"0123456789", 5);
        w.until(5, "reset", |w| w.sock(h).state() == tcp::State::Closed);
        w.sockets.remove(h);
    }
    assert!(w.link.rsts > 0);
    // Both ends finishing at the same moment.
    let mut rng = Rng(7);
    for i in 0..200 {
        let h = w.tcp(far4(), 88, 4096);
        w.connected(h);
        w.send_all(h, b"go", 5);
        w.idle(Duration::from_micros(rng.below(1500)));
        w.sock(h).close();
        let got = w.recv_end(h, 10);
        assert_eq!(got, b"bye", "round {i}");
        w.finish(h);
    }
    // DNS over TCP to the adapter's address is kind 4.
    let h = w.tcp(IpAddress::v4(10, 99, 0, 1), 53, 4096);
    w.connected(h);
    w.send_all(h, &[0, 3, b'a', b'b', b'c'], 5);
    assert_eq!(w.recv_n(h, 12, 5), b"\0\x0aabc+answer");
    assert_eq!(w.seen.hellos.lock().unwrap().last().unwrap().0, 4);
    w.sock(h).close();
    w.recv_end(h, 10);
    w.finish(h);
    w.until(5, "inner closed", |w| w.seen.open.load(SeqCst) == 0);
    // Nothing is made for broadcast or multicast.
    let conns = w.seen.conns.load(SeqCst);
    for to in [IpAddress::v4(10, 99, 0, 255), IpAddress::v4(239, 255, 255, 250), IpAddress::v4(255, 255, 255, 255), IpAddress::v6(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), IpAddress::v6(0xfe80, 0, 0, 0, 0, 0, 0, 1)] {
        let p = udp_packet(to, 42000, 5353, b"anyone");
        w.link.raw_send(&p);
    }
    w.idle(Duration::from_millis(300));
    assert_eq!(w.seen.conns.load(SeqCst), conns, "a flow for broadcast or multicast");
    w.healthy();
    println!("  {}", w.cost().show());
}

// Hand-made segments: overlapping, repeated, early, past the window.
fn segments(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for (round, iss) in [1000u32, u32::MAX - 3000].into_iter().enumerate() {
        let sport = 41000 + round as u16;
        let mut c = Raw { sport, dport: 9, seq: iss, ack: 0 };
        let syn = c.packet(iss, 2, 65535, &[2, 4, 5, 0x64, 1, 3, 3, 2], &[]);
        w.link.raw_send(&syn);
        let a = w.raw_wait(&c, |f, _, _| f & 0x12 == 0x12);
        assert_eq!(a.2, iss.wrapping_add(1), "SYN-ACK acknowledges the SYN");
        c.ack = a.1.wrapping_add(1);
        c.seq = iss.wrapping_add(1);
        let hello = c.packet(c.seq, 16, 65535, &[], &[]);
        w.link.raw_send(&hello);

        let total = 40_000usize;
        let data: Vec<u8> = (0..total as u64).map(pat).collect();
        let first = c.seq;
        // Pieces that arrive early are kept: once the gap before them is
        // filled, one acknowledgement covers all of them.
        for (a, b) in [(2000, 3000), (1000, 2000), (3000, 3500), (0, 1000)] {
            let p = c.packet(first.wrapping_add(a), 16, 65535, &[], &data[a as usize..b as usize]);
            w.link.raw_send(&p);
        }
        w.raw_wait(&c, |f, _, ack| f & 16 != 0 && ack == first.wrapping_add(3500));
        // Pieces in a jumbled order with overlaps, all inside the window.
        let mut rng = Rng(99 + round as u64);
        let mut pieces = Vec::new();
        let mut at = 0;
        while at < total {
            let n = 1 + rng.below(1300) as usize;
            let back = rng.below(200).min(at as u64) as usize;
            pieces.push((at - back, (at + n).min(total)));
            at += n;
        }
        for i in 0..pieces.len() {
            let j = i + rng.below(5).min((pieces.len() - 1 - i) as u64) as usize;
            pieces.swap(i, j);
        }
        let mut acked = 0u32;
        let t = Clock::now();
        while (acked as usize) < total {
            assert!(t.elapsed() < Duration::from_secs(20), "stuck at {acked}");
            for &(a, b) in pieces.iter().filter(|p| p.1 > acked as usize && p.0 < acked as usize + 30_000) {
                let p = c.packet(first.wrapping_add(a as u32), 16, 65535, &[], &data[a..b]);
                w.link.raw_send(&p);
                if rng.below(10) == 0 {
                    w.link.raw_send(&p);
                }
            }
            while w.link.wait(20) {
                let Some(p) = w.link.raw_recv() else { break };
                if let Some((f, _, ackno, dport)) = seg(&p) {
                    if dport == sport && f & 16 != 0 {
                        assert_eq!(f & 4, 0, "unexpected reset");
                        let n = ackno.wrapping_sub(first);
                        if n <= total as u32 {
                            acked = acked.max(n);
                        }
                    }
                }
            }
        }
        let fin = c.packet(first.wrapping_add(total as u32), 17, 65535, &[], &[]);
        w.link.raw_send(&fin);
        // The program checks content and count, then answers 9 bytes and ends.
        let mut reply = Vec::new();
        let t = Clock::now();
        let mut fin_seen = false;
        while !fin_seen {
            assert!(t.elapsed() < Duration::from_secs(10), "no reply");
            if !w.link.wait(20) {
                continue;
            }
            let Some(p) = w.link.raw_recv() else { continue };
            let Some((f, seq, _, dport)) = seg(&p) else { continue };
            if dport != sport {
                continue;
            }
            let (_, _, at, len) = parse(&p).unwrap();
            let body = &p[at + (p[at + 12] >> 4) as usize * 4..at + len];
            if seq == c.ack.wrapping_add(reply.len() as u32) {
                reply.extend_from_slice(body);
                if f & 1 != 0 {
                    fin_seen = true;
                }
            }
        }
        assert_eq!(u64::from_be_bytes(reply[..8].try_into().unwrap()), total as u64);
        assert_eq!(reply[8], 1, "content differs");
        let last = c.packet(first.wrapping_add(total as u32 + 1), 16, 65535, &[], &[]);
        let mut last = last;
        let (_, _, at, _) = parse(&last).unwrap();
        last[at + 8..at + 12].copy_from_slice(&c.ack.wrapping_add(10).to_be_bytes());
        fix(&mut last);
        w.link.raw_send(&last);
    }
    // Windows forgot a connection and uses the port again: an ACK, then after
    // its reset a new connection.
    let mut c = Raw { sport: 41500, dport: 7, seq: 0, ack: 0 };
    let syn = c.packet(500, 2, 65535, &[], &[]);
    w.link.raw_send(&syn);
    let a = w.raw_wait(&c, |f, _, _| f == 0x12);
    c.ack = a.1.wrapping_add(1);
    let hello = c.packet(501, 16, 65535, &[], b"old");
    w.link.raw_send(&hello);
    w.raw_wait(&c, |f, _, ack| f & 16 != 0 && ack == 504);
    let again = c.packet(90_000, 2, 65535, &[], &[]);
    w.link.raw_send(&again);
    let b = w.raw_wait(&c, |f, _, ack| f == 16 && ack == 504);
    let rst = c.packet(b.2, 4, 0, &[], &[]);
    w.link.raw_send(&rst);
    w.link.raw_send(&again);
    w.raw_wait(&c, |f, _, ack| f == 0x12 && ack == 90_001);
    println!("  overlapping, repeated and early segments arrive in order; a forgotten connection gives way");
    w.healthy();
}

/// A hand-made client: 10.99.0.2 to 93.184.215.14.
pub struct Raw {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
}

impl Raw {
    pub fn packet(&mut self, seq: u32, flags: u8, win: u16, opts: &[u8], data: &[u8]) -> Vec<u8> {
        let hlen = 20 + opts.len();
        let total = 20 + hlen + data.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&WIN4);
        p[16..20].copy_from_slice(&[93, 184, 215, 14]);
        p[20..22].copy_from_slice(&self.sport.to_be_bytes());
        p[22..24].copy_from_slice(&self.dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&self.ack.to_be_bytes());
        p[32] = ((hlen / 4) as u8) << 4;
        p[33] = flags;
        p[34..36].copy_from_slice(&win.to_be_bytes());
        p[40..40 + opts.len()].copy_from_slice(opts);
        p[20 + hlen..].copy_from_slice(data);
        fix(&mut p);
        p
    }
}

/// (flags, seq, ack, destination port) of a TCP packet.
fn seg(p: &[u8]) -> Option<(u8, u32, u32, u16)> {
    let (_, proto, at, len) = parse(p)?;
    if proto != 6 || len < 20 {
        return None;
    }
    Some((
        p[at + 13],
        u32::from_be_bytes(p[at + 4..at + 8].try_into().unwrap()),
        u32::from_be_bytes(p[at + 8..at + 12].try_into().unwrap()),
        u16::from_be_bytes([p[at + 2], p[at + 3]]),
    ))
}

impl Win {
    fn raw_wait(&mut self, c: &Raw, mut f: impl FnMut(u8, u32, u32) -> bool) -> (u8, u32, u32) {
        let t = Clock::now();
        loop {
            assert!(t.elapsed() < Duration::from_secs(10), "no packet for port {}", c.sport);
            if !self.link.wait(20) {
                continue;
            }
            let Some(p) = self.link.raw_recv() else { continue };
            if let Some((fl, seq, ack, dport)) = seg(&p) {
                if dport == c.sport && f(fl, seq, ack) {
                    return (fl, seq, ack);
                }
            }
        }
    }
}

fn bulk(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for (name, to) in [("IPv4", far4()), ("IPv6", far6())] {
        for down in [false, true] {
            let c0 = w.cost();
            let t = Clock::now();
            w.link.again = 0;
            w.link.data_segs = 0;
            w.link.gaps.clear();
            let rate = if down {
                w.download(to, 100_000_000, 60, Duration::ZERO, |_| {})
            } else {
                w.upload(to, 9, 100_000_000, 60, |_, _| {})
            };
            let c1 = w.cost();
            println!(
                "  {name} {}: 100 MB, {rate:.0} MB/s, pump processor {:.0}% of one core ({} ms), content checked",
                if down { "down" } else { "up  " },
                (c1.cpu_ms - c0.cpu_ms) as f64 / t.elapsed().as_secs_f64() / 10.0,
                c1.cpu_ms - c0.cpu_ms
            );
            if down {
                let g = &w.link.gaps;
                println!("    {} data segments, {} sent again, {} pauses over 30 ms ({} ms in all)", w.link.data_segs, w.link.again, g.len(), g.iter().sum::<u128>());
            }
        }
    }
    w.healthy();
    println!("  after: {}", w.cost().show());
}

fn many(exe: &str) {
    let mut w = Win::new(exe, &[]);
    w.idle(Duration::from_millis(300));
    let c0 = w.cost();
    println!("  no flows: {}", c0.show());
    let hs: Vec<SocketHandle> = (0..500).map(|i| w.tcp(if i % 2 == 0 { far4() } else { far6() }, 7, 4096)).collect();
    w.until(40, "500 connections", |w| hs.iter().all(|&h| w.sock(h).state() == tcp::State::Established));
    let data: Vec<u8> = (0..2000).map(pat).collect();
    for &h in &hs {
        w.send_all(h, &data, 10);
    }
    for &h in &hs {
        assert_eq!(w.recv_n(h, data.len(), 20), data);
    }
    let c1 = w.cost();
    println!("  500 flows open: {}", c1.show());
    println!(
        "  per flow: {:.0} KB private, {:.0} KB working set",
        (c1.private - c0.private) as f64 / 500.0 / 1024.0,
        (c1.ws.saturating_sub(c0.ws)) as f64 / 500.0 / 1024.0
    );
    // Quiet flows must cost nothing.
    w.idle(Duration::from_millis(1500));
    let a = w.cost();
    std::thread::sleep(Duration::from_secs(5));
    let b = w.cost();
    println!("  5 s at rest with 500 flows: {} ms of processor", b.cpu_ms - a.cpu_ms);
    let rate = w.upload(far4(), 9, 20_000_000, 40, |_, _| {});
    println!("  one upload beside 500 quiet flows: {rate:.0} MB/s");
    for &h in &hs {
        w.sock(h).close();
    }
    w.until(40, "500 closed", |w| w.seen.open.load(SeqCst) == 0 && hs.iter().all(|&h| !w.sock(h).may_recv()));
    w.idle(Duration::from_millis(6000));
    println!("  all closed: {}", w.cost().show());
    w.healthy();
}

fn short(exe: &str) {
    let mut w = Win::new(exe, &[]);
    let data: Vec<u8> = (0..100).map(pat).collect();
    let t = Clock::now();
    let mut marks = Vec::new();
    for i in 0..5000u32 {
        let h = w.tcp(far4(), 7, 2048);
        w.connected(h);
        w.send_all(h, &data, 10);
        assert_eq!(w.recv_n(h, 100, 10), data, "flow {i}");
        w.sock(h).close();
        w.recv_end(h, 10);
        w.sockets.remove(h);
        if i == 999 || i == 2999 || i == 4999 {
            let c = w.cost();
            println!("  after {} flows: {}", i + 1, c.show());
            marks.push(c);
        }
    }
    println!("  {:.0} flows a second", 5000.0 / t.elapsed().as_secs_f64());
    let grow = marks[2].private as i64 - marks[1].private as i64;
    assert!(grow < 2_000_000, "memory still growing: {grow} bytes over the last 2000 flows");
    assert!(marks[2].handles < marks[1].handles + 20, "handles growing");
    w.until(10, "inner closed", |w| w.seen.open.load(SeqCst) == 0);
    assert_eq!(w.seen.conns.load(SeqCst), 5000);
    w.healthy();
}

fn halfclose(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for to in [far4(), far6()] {
        // Windows ends first and still gets everything back.
        let h = w.tcp(to, 7, 64 << 10);
        w.connected(h);
        let data: Vec<u8> = (0..1_000_000).map(pat).collect();
        let mut at = 0;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        w.until(30, "echo after our end", |w| {
            let s = w.sock(h);
            if at < data.len() && s.can_send() {
                at += s.send_slice(&data[at..]).unwrap();
                if at == data.len() {
                    s.close();
                }
            }
            while s.can_recv() {
                let n = s.recv_slice(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            at == data.len() && !s.may_recv()
        });
        assert_eq!(got.len(), data.len());
        assert!(got == data);
        w.finish(h);
        // The program ends first and still hears what comes after.
        let before = w.seen.ends.load(SeqCst);
        let h = w.tcp(to, 19, 64 << 10);
        w.connected(h);
        w.send_all(h, &1_000_000u64.to_be_bytes(), 5);
        let got = w.recv_end(h, 20);
        assert_eq!(got.len(), 1_000_000);
        assert!(w.sock(h).state() == tcp::State::CloseWait);
        w.idle(Duration::from_millis(500));
        w.send_all(h, b"still here", 5);
        w.sock(h).close();
        w.until(10, "the program heard it", |w| w.seen.ends.load(SeqCst) == before + 1);
        assert_eq!(w.seen.log.lock().unwrap().last().unwrap(), "after-eof:still here");
        w.finish(h);
    }
    w.until(5, "inner closed", |w| w.seen.open.load(SeqCst) == 0);
    w.healthy();
}

fn refused(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for to in [far4(), far6()] {
        let t = Clock::now();
        let rsts = w.link.rsts;
        let h = w.tcp(to, 81, 4096);
        w.until(5, "refusal", |w| w.sock(h).state() == tcp::State::Closed);
        assert!(w.link.rsts > rsts && w.link.syn_acks == 0);
        println!("  refused: reset after {} ms", t.elapsed().as_millis());
        w.sockets.remove(h);
    }
    // Too slow: silence, and the next SYN tries again.
    let rsts = w.link.rsts;
    let conns = w.seen.conns.load(SeqCst);
    let h = w.tcp(far4(), 82, 4096);
    w.idle(Duration::from_secs(5));
    let tries = w.seen.conns.load(SeqCst) - conns;
    println!("  too slow: {tries} attempts in 5 s, no answer to Windows");
    assert!(tries >= 2 && w.link.rsts == rsts && w.link.syn_acks == 0);
    assert_eq!(w.sock(h).state(), tcp::State::SynSent);
    w.sock(h).abort();
    w.idle(Duration::from_millis(200));
    w.sockets.remove(h);
    // Never answers: repeated SYNs make no second attempt.
    w.until(5, "inner closed", |w| w.seen.open.load(SeqCst) == 0);
    let conns = w.seen.conns.load(SeqCst);
    let sent = w.link.sent;
    let h = w.tcp(far4(), 83, 4096);
    w.idle(Duration::from_secs(8));
    let syns = w.link.sent - sent;
    println!("  silent: {syns} SYNs, {} inner connection, no answer", w.seen.conns.load(SeqCst) - conns);
    assert!(syns >= 3 && w.seen.conns.load(SeqCst) - conns == 1 && w.link.syn_acks == 0);
    // Windows gives up with a reset (it knows no sequence of ours: SYN_SENT sends none),
    // so the flow is dropped after 30 s.
    w.sockets.remove(h);
    w.until(30, "the waiting flow is given up", |w| w.seen.open.load(SeqCst) == 0);
    w.healthy();
}

fn slow(exe: &str) {
    let mut w = Win::new(exe, &[]);
    let t = Clock::now();
    let c0 = w.cost();
    let mut stall = (0u64, 0u64);
    w.upload(far4(), 84, 40_000_000, 60, |at, w| {
        if t.elapsed() > Duration::from_millis(9000) && stall.0 == 0 {
            stall = (at, w.cost().private as u64);
        }
    });
    println!(
        "  program stops reading for 10 s: Windows could hand over {:.2} MB of 40, pump private +{:.0} KB",
        stall.0 as f64 / 1e6,
        (stall.1 as f64 - c0.private as f64) / 1024.0
    );
    assert!(stall.0 > 0 && stall.0 < 12_000_000, "no back-pressure");
    let given0 = w.seen.given.load(SeqCst);
    let t = Clock::now();
    let mut held = 0;
    let c0 = w.cost();
    let mut cpu = (0, 0);
    w.download(far4(), 40_000_000, 60, Duration::from_secs(10), |w| {
        let e = t.elapsed();
        if e > Duration::from_secs(3) && cpu.0 == 0 {
            cpu.0 = w.cost().cpu_ms;
        }
        if e > Duration::from_millis(9000) && held == 0 {
            held = w.seen.given.load(SeqCst) - given0;
            cpu.1 = w.cost().cpu_ms;
        }
    });
    println!(
        "  Windows stops reading for 10 s: the program could write {:.2} MB of 40; pump used {} ms of processor in 6 s of that",
        held as f64 / 1e6,
        cpu.1 - cpu.0
    );
    assert!(held > 0 && held < 12_000_000, "no back-pressure");
    let _ = c0;
    w.healthy();
}

fn loss(exe: &str) {
    let mut w = Win::new(exe, &[]);
    w.link.fault = 5;
    for (name, to) in [("IPv4", far4()), ("IPv6", far6())] {
        let up = w.upload(to, 9, 500_000, 60, |_, _| {});
        let down = w.download(to, 2_000_000, 60, Duration::ZERO, |_| {});
        println!("  {name}, 5% lost, repeated and reordered each way: up {up:.2} MB/s, down {down:.1} MB/s, content checked");
    }
    let mut dropped = w.link.dropped;
    // Many small connections under the same faults: handshakes and closes.
    for i in 0..100 {
        let h = w.tcp(far4(), 7, 4096);
        w.until(30, "connect", |w| w.sock(h).state() == tcp::State::Established);
        w.send_all(h, b"ping", 10);
        assert_eq!(w.recv_n(h, 4, 20), b"ping", "flow {i}");
        w.sock(h).close();
        w.recv_end(h, 30);
        w.sockets.remove(h);
    }
    dropped = w.link.dropped - dropped;
    println!("  100 short connections under the same faults ({dropped} packets dropped): all complete");
    w.healthy();
}

fn wrap(exe: &str) {
    for fault in [0, 5] {
        let mut w = Win::new(exe, &["--iss", "4294900000"]);
        w.link.shift = Some(4294900000);
        w.link.fault = fault;
        // Both directions of one connection cross 2^32.
        let total: usize = 3_000_000;
        let data: Vec<u8> = (0..total as u64).map(pat).collect();
        let h = w.tcp(far4(), 7, 128 << 10);
        let mut at = 0;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        w.until(60, "echo across the wrap", |w| {
            let s = w.sock(h);
            if at < total && s.can_send() {
                at += s.send_slice(&data[at..]).unwrap();
            }
            while s.can_recv() {
                let n = s.recv_slice(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            got.len() >= total
        });
        assert!(got == data);
        w.sock(h).close();
        w.recv_end(h, 20);
        w.finish(h);
        assert!(w.link.wrapped, "the sequence numbers never wrapped");
        println!("  {total} bytes echoed across 2^32 with {fault}% faults");
        w.healthy();
    }
}

fn udp_packet(to: IpAddress, sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let v4 = matches!(to, IpAddress::Ipv4(_));
    let ip = if v4 { 20 } else { 40 };
    let mut p = vec![0u8; ip + 8 + data.len()];
    if v4 {
        p[0] = 0x45;
        let n = p.len() as u16;
        p[2..4].copy_from_slice(&n.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&WIN4);
        let IpAddress::Ipv4(a) = to else { unreachable!() };
        p[16..20].copy_from_slice(&a.octets());
    } else {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        let w = Ipv6Address::new(WIN6[0], WIN6[1], WIN6[2], WIN6[3], WIN6[4], WIN6[5], WIN6[6], WIN6[7]);
        p[8..24].copy_from_slice(&w.octets());
        p[24..40].copy_from_slice(&octets(to));
    }
    p[ip..ip + 2].copy_from_slice(&sport.to_be_bytes());
    p[ip + 2..ip + 4].copy_from_slice(&dport.to_be_bytes());
    p[ip + 4..ip + 6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    p[ip + 8..].copy_from_slice(data);
    fix(&mut p);
    p
}

impl Win {
    fn udp(&mut self, port: u16) -> SocketHandle {
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 64 << 10]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 64 << 10]),
        );
        s.bind(port).unwrap();
        self.sockets.add(s)
    }

    fn ask(&mut self, h: SocketHandle, to: IpAddress, port: u16, data: &[u8]) -> (Vec<u8>, IpEndpoint) {
        self.sockets.get_mut::<udp::Socket>(h).send_slice(data, (to, port)).unwrap();
        let mut got = None;
        let mut buf = vec![0u8; 65536];
        self.until(5, &format!("a UDP answer for {} bytes", data.len()), |w| {
            let s = w.sockets.get_mut::<udp::Socket>(h);
            if let Ok((n, m)) = s.recv_slice(&mut buf) {
                got = Some((buf[..n].to_vec(), m.endpoint));
            }
            got.is_some()
        });
        got.unwrap()
    }

    fn expect_unreachable(&mut self, to: IpAddress, sport: u16, dport: u16) {
        let before = self.link.seen_icmp.len();
        let p = udp_packet(to, sport, dport, b"knock");
        self.link.raw_send(&p);
        self.until(5, "port unreachable", |w| w.link.seen_icmp.len() > before);
        let r = self.link.seen_icmp.last().unwrap().clone();
        assert!(check(&r), "ICMP checksum");
        let (v, proto, at, len) = parse(&r).unwrap();
        let (kind, code) = (r[at], r[at + 1]);
        if v == 4 {
            assert_eq!((proto, kind, code), (1, 3, 3));
            assert_eq!(&r[12..16], &p[16..20], "from the address that was asked");
            assert_eq!(&r[16..20], &WIN4);
        } else {
            assert_eq!((proto, kind, code), (58, 1, 4));
            assert_eq!(&r[8..24], &p[24..40]);
            assert_eq!(&r[24..40], &p[8..24]);
        }
        // What it quotes starts with the packet's addresses and ports.
        let q = &r[at + 8..at + len];
        let ip = if v == 4 { 20 } else { 40 };
        assert_eq!(&q[ip - if v == 4 { 8 } else { 32 }..ip], &p[ip - if v == 4 { 8 } else { 32 }..ip]);
        assert_eq!(&q[ip..ip + 4], &p[ip..ip + 4]);
    }
}

fn udp_case(exe: &str) {
    let mut w = Win::new(exe, &[]);
    for (i, to) in [far4(), far6()].into_iter().enumerate() {
        let h = w.udp(50000 + i as u16);
        let max = if i == 0 { 1392 } else { 1372 };
        for n in 0..=max {
            let data: Vec<u8> = (0..n as u64).map(|j| pat(j + n as u64)).collect();
            let (got, from) = w.ask(h, to, 7, &data);
            assert!(got == data, "size {n}");
            assert_eq!(from, IpEndpoint::new(to, 7));
        }
        // One program port, several destinations.
        let (got, from) = w.ask(h, to, 5000, b"other port");
        assert_eq!((got.as_slice(), from.port), (&b"other port"[..], 5000));
        println!("  IPv{} echo: every size 0 to {max}", if i == 0 { 4 } else { 6 });
    }
    let hellos: Vec<_> = w.seen.hellos.lock().unwrap().clone();
    assert_eq!(hellos.len(), 2, "one inner connection per program port: {hellos:?}");
    assert_eq!((hellos[0].0, hellos[0].1), (2, 50000));

    // DNS to the adapter's own address.
    for (i, to) in [IpAddress::v4(10, 99, 0, 1), IpAddress::v6(0xfd6b, 0x6e65, 0x7400, 0, 0, 0, 0, 1)].into_iter().enumerate() {
        let h = w.udp(51000 + i as u16);
        let (got, from) = w.ask(h, to, 53, b"query one");
        assert_eq!(got, b"query one+answer");
        assert_eq!(from, IpEndpoint::new(to, 53));
        let last = *w.seen.hellos.lock().unwrap().last().unwrap();
        assert_eq!((last.0, last.1, last.3), (4, 51000 + i as u16, 53));
    }
    println!("  DNS over both families goes as kind 4");

    // Answers larger than a packet arrive in fragments.
    let h = w.udp(52000);
    let (got, _) = w.ask(h, far4(), 7, b"big:3000");
    assert!(got == (0..3000).map(pat).collect::<Vec<u8>>());
    println!("  IPv4 answer of 3000 bytes reassembled from {} fragments", w.link.seen_frag.len());
    w.link.seen_frag.clear();
    let p = udp_packet(far6(), 52001, 7, b"big:5000");
    w.link.raw_send(&p);
    let mut whole = vec![0u8; 5008];
    let mut have = 0;
    w.until(5, "IPv6 fragments", |w| {
        w.link.raw_recv();
        have = 0;
        for f in &w.link.seen_frag {
            let off = u16::from_be_bytes([f[42], f[43]]) as usize & !7;
            let n = f.len() - 48;
            whole[off..off + n].copy_from_slice(&f[48..]);
            have += n;
        }
        have >= 5008
    });
    assert!(whole[8..] == (0..5000).map(pat).collect::<Vec<u8>>()[..]);
    assert!(w.link.seen_frag.iter().all(|f| f.len() <= 1420));
    let mut joined = w.link.seen_frag[0][..40].to_vec();
    joined[4..6].copy_from_slice(&5008u16.to_be_bytes());
    joined[6] = 17;
    joined.extend_from_slice(&whole);
    assert!(check(&joined), "UDP checksum over the fragments");
    println!("  IPv6 answer of 5000 bytes: {} fragments, checksum right", w.link.seen_frag.len());

    w.expect_unreachable(far4(), 53000, 443);
    w.expect_unreachable(far6(), 53001, 443);
    println!("  port 443 answered with port unreachable, both families");
    w.expect_unreachable(far4(), 53002, 86);
    w.expect_unreachable(far6(), 53003, 86);
    println!("  a refused UDP flow is reported the same way");

    // Quiet flows are forgotten: DNS after 10 s, others after 60.
    let open = w.seen.open.load(SeqCst);
    let t = Clock::now();
    w.until(20, "DNS flows end", |w| w.seen.open.load(SeqCst) <= open - 2);
    println!("  the two DNS flows ended after {:.0} s of silence", t.elapsed().as_secs_f64());
    w.until(60, "UDP flows end", |w| w.seen.open.load(SeqCst) == 0);
    println!("  the other UDP flows ended after {:.0} s", t.elapsed().as_secs_f64());

    // Without the block, port 443 is an ordinary flow.
    drop(w);
    let mut w = Win::new(exe, &["--quic", "0"]);
    let h = w.udp(54000);
    assert_eq!(w.ask(h, far4(), 443, b"quic").0, b"quic");
    w.healthy();
}

// Random and damaged packets. Nothing may stop the pump or grow without end.
fn fuzz(exe: &str) {
    let mut w = Win::new(exe, &[]);
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let mut templates = Vec::new();
    for (i, dport) in [7u16, 9, 81, 83].into_iter().enumerate() {
        let mut c = Raw { sport: 30000 + i as u16, dport, seq: 5, ack: 9 };
        templates.push(c.packet(5, 2, 65535, &[2, 4, 5, 0x64, 1, 3, 3, 8, 4, 2, 0, 0], &[]));
        templates.push(c.packet(6, 16, 100, &[], &[1; 200]));
        templates.push(c.packet(6, 17, 0, &[5, 10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0], &[2; 50]));
    }
    templates.push(udp_packet(far4(), 30100, 7, &[3; 100]));
    templates.push(udp_packet(far6(), 30101, 7, &[4; 100]));
    templates.push(udp_packet(IpAddress::v4(10, 99, 0, 1), 30102, 53, &[5; 40]));
    templates.push(udp_packet(far6(), 30103, 443, &[6; 40]));
    // A real IPv6 SYN with an extension header in front.
    let mut six = udp_packet(far6(), 30104, 7, &[0; 20]);
    six[6] = 0;
    six[40..48].copy_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]);
    templates.push(six);

    let c0 = w.cost();
    let t = Clock::now();
    let mut counts = [0u32; 4];
    for i in 0..200_000u32 {
        let mut p = if rng.below(4) == 0 {
            let n = rng.below(1500) as usize;
            let mut p: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            if n > 0 && rng.below(2) == 0 {
                p[0] = if rng.below(2) == 0 { 0x45 } else { 0x60 };
            }
            counts[0] += 1;
            p
        } else {
            let mut p = templates[rng.below(templates.len() as u64) as usize].clone();
            // Spread over many flows.
            if p.len() > 44 && rng.below(3) == 0 {
                let at = if p[0] >> 4 == 4 { 20 } else { 40 };
                p[at + 1] = rng.next() as u8;
            }
            for _ in 0..1 + rng.below(6) {
                let k = if rng.below(3) == 0 { rng.below(p.len() as u64) } else { rng.below(p.len().min(64) as u64) } as usize;
                p[k] = match rng.below(4) {
                    0 => 0,
                    1 => 255,
                    2 => p[k] ^ (1 << rng.below(8)),
                    _ => rng.next() as u8,
                };
            }
            match rng.below(8) {
                0 => p.truncate(rng.below(p.len() as u64 + 1) as usize),
                1 => p.extend((0..rng.below(100)).map(|_| rng.next() as u8)),
                _ => {}
            }
            counts[1] += 1;
            p
        };
        // Most with right checksums, so that they get past the door.
        if rng.below(4) != 0 {
            fix(&mut p);
            counts[2] += 1;
        }
        let _ = w.link.sock.send(&p);
        if i % 64 == 63 {
            // A packet the pump always answers: once the answer is here,
            // everything sent before it has been looked at.
            let knock = udp_packet(far4(), 60000, 443, b"knock");
            let _ = w.link.sock.send(&knock);
            let t = Clock::now();
            loop {
                assert!(t.elapsed() < Duration::from_secs(5), "the pump stopped answering at packet {i}");
                if !w.link.wait(20) {
                    continue;
                }
                let Some(r) = w.link.raw_recv() else { continue };
                counts[3] += 1;
                if r.len() > 50 && r[9] == 1 && r[48..50] == 60000u16.to_be_bytes() {
                    break;
                }
            }
            if i % 6400 == 6399 {
                std::thread::sleep(Duration::from_millis(2));
                assert!(w.pump.try_wait().unwrap().is_none(), "the pump died at packet {i}");
            }
        }
    }
    let c1 = w.cost();
    println!(
        "  200000 packets ({} random, {} mutated, {} with fixed checksums) in {:.1} s, {} packets back",
        counts[0], counts[1], counts[2], t.elapsed().as_secs_f64(), counts[3]
    );
    println!("  before: {}", c0.show());
    println!("  after:  {}", c1.show());
    assert!(w.pump.try_wait().unwrap().is_none(), "the pump died");
    assert!(c1.private < 900_000_000, "memory not bounded");
    assert_eq!(w.link.bad, 0);
    // It still works.
    let t = Clock::now();
    w.until(50, "leftovers gone", |w| {
        drain(w);
        t.elapsed() > Duration::from_secs(1)
    });
    let h = w.tcp(far4(), 7, 4096);
    w.connected(h);
    w.send_all(h, b"alive", 10);
    assert_eq!(w.recv_n(h, 5, 10), b"alive");
    println!("  a normal connection still works; {}", w.cost().show());
    // Half-made flows go after their time limits (SYN-ACK 17 s, waiting 30 s, UDP 60 s).
    let t = Clock::now();
    w.until(75, "fuzz leftovers to go", |w| {
        drain(w);
        t.elapsed() > Duration::from_secs(62)
    });
    let c = w.cost();
    println!("  62 s later: {} ({} inner connections still open)", c.show(), w.seen.open.load(SeqCst));
    assert!(c.handles < 150 && c.private < 12_000_000, "leftovers stayed");
}

fn drain(w: &mut Win) -> u32 {
    let mut n = 0;
    while let Some(_) = w.link.raw_recv() {
        n += 1;
    }
    n
}

fn flood(exe: &str) {
    let mut w = Win::new(exe, &[]);
    let c0 = w.cost();
    let t = Clock::now();
    let mut syns = 0;
    for round in 0..4u16 {
        for i in 0..5000u16 {
            let mut c = Raw { sport: 1000 + i, dport: 83, seq: 1, ack: 0 };
            let mut p = c.packet(1, 2, 65535, &[], &[]);
            p[19] = 14 + round as u8;
            fix(&mut p);
            w.link.raw_send(&p);
            syns += 1;
            if i % 32 == 31 {
                drain(&mut w);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let end = Clock::now();
    let mut at = 0;
    while end.elapsed() < Duration::from_secs(6) {
        drain(&mut w);
        if end.elapsed().as_secs() >= at {
            println!("    {} s after the flood: {} inner connections", at, w.seen.conns.load(SeqCst));
            at += 1;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let c1 = w.cost();
    println!("  {syns} SYNs to a destination that never answers, {:.1} s", t.elapsed().as_secs_f64());
    println!("  resets for a full table: {}; inner connections: {}", w.link.rsts, w.seen.conns.load(SeqCst));
    println!("  before: {}", c0.show());
    println!("  with the table full: {}", c1.show());
    assert!(w.seen.conns.load(SeqCst) <= 4096);
    assert!(w.link.rsts > 10_000, "a full table must refuse");
    w.until(45, "the waiting flows are given up", |w| w.seen.open.load(SeqCst) == 0);
    let h = w.tcp(far4(), 7, 4096);
    w.connected(h);
    w.send_all(h, b"alive", 10);
    assert_eq!(w.recv_n(h, 5, 10), b"alive");
    println!("  afterwards a normal connection works; {}", w.cost().show());
    w.healthy();
}

// A silent connection that still answers is kept; one whose Windows end is
// gone is closed.
fn quiet(exe: &str) {
    let mut w = Win::new(exe, &["--quiet", "2"]);
    let h = w.tcp(far4(), 7, 4096);
    w.connected(h);
    let before = w.link.got;
    w.idle(Duration::from_secs(9));
    println!("  9 s silent, probe after 2 s: {} probes, still open", w.link.got - before);
    assert!(w.link.got - before >= 3);
    w.send_all(h, b"awake", 5);
    assert_eq!(w.recv_n(h, 5, 5), b"awake");
    // Let our acknowledgement go out, so that nothing is left unanswered.
    w.idle(Duration::from_millis(500));
    let open = w.seen.open.load(SeqCst);
    let t = Clock::now();
    // Stop answering: nothing drives the sockets from here on.
    while w.seen.open.load(SeqCst) == open {
        drain(&mut w);
        std::thread::sleep(Duration::from_millis(50));
        assert!(t.elapsed() < Duration::from_secs(30), "a dead flow stayed");
    }
    println!("  unanswered: closed after {:.0} s", t.elapsed().as_secs_f64());
}

// The pump ends when the process that started it ends.
fn orphan(exe: &str) {
    let secret: String = crate::peer::SECRET.iter().map(|b| format!("{b:02x}")).collect();
    let mut parent = std::process::Command::new("ping").args(["-n", "3", "127.0.0.1"]).stdout(std::process::Stdio::null()).creation_flags(0x0800_0000).spawn().unwrap();
    let mut pump = std::process::Command::new(exe)
        .args(["40000", &secret, "--udp", "41999", "41998", "--parent", &parent.id().to_string()])
        .creation_flags(0x0800_0000)
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(pump.try_wait().unwrap().is_none(), "ended too early");
    parent.wait().unwrap();
    let t = Clock::now();
    while pump.try_wait().unwrap().is_none() {
        if t.elapsed() > Duration::from_secs(3) {
            let _ = pump.kill();
            panic!("the pump outlived its parent");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    println!("  the pump ended {} ms after its parent", t.elapsed().as_millis());
}

// One program opens more UDP flows than the table holds, each sends once.
fn udp_full(exe: &str) {
    let mut w = Win::new(exe, &[]);
    w.idle(Duration::from_millis(300));
    let knock = |w: &mut Win, port: u16| {
        let p = udp_packet(far4(), port, 7, b"once");
        w.link.raw_send(&p);
    };
    for i in 0..1100u16 {
        knock(&mut w, 20000 + i);
        if i % 20 == 19 {
            w.idle(Duration::from_millis(5));
        }
    }
    w.idle(Duration::from_millis(1500));
    let hellos = w.seen.hellos.lock().unwrap().len();
    let open = w.seen.open.load(SeqCst);
    println!("  1100 sockets sent once: {hellos} inner connections made, {open} open");

    // a name lookup finds a place
    let h = w.udp(53000);
    let (got, _) = w.ask(h, IpAddress::v4(10, 99, 0, 1), 53, b"name");
    assert_eq!(got, b"name+answer");
    // and so does a new flow
    let h = w.udp(53001);
    let (got, _) = w.ask(h, far4(), 7, b"new");
    assert_eq!(got, b"new");
    println!("  a name lookup and a new flow work");
    w.idle(Duration::from_millis(300));
    let open = w.seen.open.load(SeqCst);
    assert!(open <= 1024, "{open} inner connections for at most 1024 flows");

    // those silent longest went, the newest stayed
    let count = |w: &Win| w.seen.hellos.lock().unwrap().len();
    let before = count(&w);
    knock(&mut w, 20000 + 1099);
    w.idle(Duration::from_millis(300));
    assert_eq!(count(&w), before, "the newest flow was still there");
    knock(&mut w, 20000);
    w.idle(Duration::from_millis(300));
    assert_eq!(count(&w), before + 1, "the oldest flow had made room");
    println!("  the flows silent longest ended, their inner connections too ({open} open)");

    // many rounds: nothing stays behind
    for i in 0..5000u16 {
        knock(&mut w, 30000 + i);
        if i % 20 == 19 {
            w.idle(Duration::from_millis(3));
        }
    }
    w.idle(Duration::from_millis(1500));
    let h = w.udp(53002);
    let (got, _) = w.ask(h, IpAddress::v4(10, 99, 0, 1), 53, b"again");
    assert_eq!(got, b"again+answer");
    let open = w.seen.open.load(SeqCst);
    assert!(open <= 1024, "{open} inner connections after 5000 more");
    println!("  after 5000 more: {open} open, {}", w.cost().show());
    w.healthy();
}
