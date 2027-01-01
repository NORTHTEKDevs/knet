// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Plays Windows (a real TCP: smoltcp) and the main program against pump.exe
// over its UDP test device. Usage: stacktest <pump.exe> <case>...
mod link;
mod peer;
mod proc;

use link::Link;
use peer::{pat, Seen};
use proc::Cost;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;
use std::time::{Duration, Instant as Clock};

const WIN4: [u8; 4] = [10, 99, 0, 2];
const WIN6: [u16; 8] = [0xfd6b, 0x6e65, 0x7400, 0, 0, 0, 0, 2];

fn far4() -> IpAddress {
    IpAddress::v4(93, 184, 215, 14)
}
fn far6() -> IpAddress {
    IpAddress::v6(0x2606, 0x2800, 0x21f, 0xcb07, 0x6820, 0x80da, 0xaf6b, 0x8b2c)
}

struct Win {
    iface: Interface,
    sockets: SocketSet<'static>,
    link: Link,
    pump: Child,
    seen: Arc<Seen>,
    port: u16,
    t0: Clock,
}

impl Drop for Win {
    fn drop(&mut self) {
        let _ = self.pump.kill();
        let _ = self.pump.wait();
    }
}

/// A free UDP port that no other test gets: test/beside.py keeps the same marks.
fn free_port() -> u16 {
    let marks = std::env::temp_dir().join("knet-test").join("ports");
    std::fs::create_dir_all(&marks).unwrap();
    let mut n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64 ^ ((std::process::id() as u64) << 32);
    for _ in 0..3000 {
        n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let port = 20000 + ((n >> 33) % 29000) as u16;
        let mark = marks.join(port.to_string());
        if std::fs::OpenOptions::new().write(true).create_new(true).open(&mark).is_err() {
            let old = std::fs::metadata(&mark).and_then(|m| m.modified()).map(|t| t.elapsed().map_or(false, |e| e.as_secs() > 3600));
            if old.unwrap_or(false) {
                let _ = std::fs::remove_file(&mark);
            }
            continue;
        }
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free port");
}

/// Waits until the packet process reads its device. Before that Windows answers a datagram with
/// "nobody is there", and what is lost then nobody sends again.
fn ready(sock: &UdpSocket, pump: &mut Child) {
    sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let t = Clock::now();
    let mut quiet = 0;
    while quiet < 2 {
        assert!(t.elapsed() < Duration::from_secs(20), "the packet process does not read its device");
        if let Ok(Some(st)) = pump.try_wait() {
            panic!("the pump ended ({st}) at the start");
        }
        let _ = sock.send(&[0]);
        match sock.recv(&mut [0; 2048]) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                quiet = 0;
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => quiet += 1,
        }
    }
    sock.set_read_timeout(None).unwrap();
}

impl Win {
    fn new(exe: &str, extra: &[&str]) -> Win {
        let (inner, seen) = peer::start();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mine = sock.local_addr().unwrap().port();
        let theirs = free_port();
        sock.connect(("127.0.0.1", theirs)).unwrap();
        let secret: String = peer::SECRET.iter().map(|b| format!("{b:02x}")).collect();
        // FULL=1 goes through dev.kry's adapter path with the stand-in, whose
        // ring is often full.
        let device = if std::env::var_os("FULL").is_some() {
            vec!["--wintun".to_string(), format!("{theirs}:{mine}")]
        } else {
            vec!["--udp".to_string(), theirs.to_string(), mine.to_string()]
        };
        let mut pump = Command::new(exe)
            .args([&inner.to_string(), &secret])
            .args(&device)
            .args(extra)
            .creation_flags(0x0800_0000) // no window
            .spawn()
            .expect("pump did not start");
        ready(&sock, &mut pump);
        let mut link = Link::new(sock);
        let t0 = Clock::now();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::from_millis(0));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(WIN4[0], WIN4[1], WIN4[2], WIN4[3]), 24)).unwrap();
            let w = WIN6;
            a.push(IpCidr::new(IpAddress::v6(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]), 64)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 99, 0, 1)).unwrap();
        iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0xfd6b, 0x6e65, 0x7400, 0, 0, 0, 0, 1)).unwrap();
        Win { iface, sockets: SocketSet::new(vec![]), link, pump, seen, port: 40000, t0 }
    }

    fn now(&self) -> Instant {
        Instant::from_micros(self.t0.elapsed().as_micros() as i64)
    }

    fn step(&mut self) {
        let before = (self.link.got, self.link.sent);
        self.link.budget = 64;
        let now = self.now();
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        if (self.link.got, self.link.sent) == before && !self.link.wait(1) {
            self.link.release_held();
        }
    }

    /// Drives the network until `f` is true. Panics after `secs`.
    fn until(&mut self, secs: u64, what: &str, mut f: impl FnMut(&mut Win) -> bool) {
        let t = Clock::now();
        loop {
            if f(self) {
                return;
            }
            self.step();
            if let Ok(Some(st)) = self.pump.try_wait() {
                panic!("the pump ended ({st}) while waiting for {what}");
            }
            assert!(t.elapsed() < Duration::from_secs(secs), "timed out after {secs} s waiting for {what}; got {} sent {} bad {}", self.link.got, self.link.sent, self.link.bad);
        }
    }

    fn idle(&mut self, d: Duration) {
        let t = Clock::now();
        while t.elapsed() < d {
            self.step();
        }
    }

    fn tcp_from(&mut self, from: u16, to: IpAddress, port: u16, buf: usize) -> SocketHandle {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; buf]), tcp::SocketBuffer::new(vec![0; buf]));
        s.set_nagle_enabled(false);
        s.connect(self.iface.context(), (to, port), from).unwrap();
        self.sockets.add(s)
    }

    fn tcp(&mut self, to: IpAddress, port: u16, buf: usize) -> SocketHandle {
        self.port += 1;
        let p = self.port;
        self.tcp_from(p, to, port, buf)
    }

    fn sock(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    fn connected(&mut self, h: SocketHandle) {
        self.until(10, "connected", |w| w.sock(h).state() == tcp::State::Established);
    }

    fn send_all(&mut self, h: SocketHandle, data: &[u8], secs: u64) {
        let mut at = 0;
        self.until(secs, "send", |w| {
            let s = w.sock(h);
            if s.can_send() {
                at += s.send_slice(&data[at..]).unwrap();
            }
            at == data.len()
        });
    }

    /// Reads until the far end finishes.
    fn recv_end(&mut self, h: SocketHandle, secs: u64) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        self.until(secs, "end of stream", |w| {
            let s = w.sock(h);
            while s.can_recv() {
                let n = s.recv_slice(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
            }
            !s.may_recv() && s.state() != tcp::State::SynSent
        });
        got
    }

    fn recv_n(&mut self, h: SocketHandle, n: usize, secs: u64) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        self.until(secs, "bytes", |w| {
            let s = w.sock(h);
            while s.can_recv() && got.len() < n {
                let k = s.recv_slice(&mut buf).unwrap();
                got.extend_from_slice(&buf[..k]);
            }
            got.len() >= n
        });
        got
    }

    /// Sends `total` pattern bytes to the discard port; the program checks them.
    fn upload(&mut self, to: IpAddress, port: u16, total: u64, secs: u64, mut watch: impl FnMut(u64, &mut Win)) -> f64 {
        let h = self.tcp(to, port, 256 << 10);
        let t = Clock::now();
        let mut at = 0u64;
        let mut reply = Vec::new();
        let mut buf = [0u8; 64];
        self.until(secs, "upload", |w| {
            watch(at, w);
            let s = w.sock(h);
            while at < total && s.can_send() {
                let n = s
                    .send(|b| {
                        let k = (b.len() as u64).min(total - at) as usize;
                        for (i, x) in b[..k].iter_mut().enumerate() {
                            *x = pat(at + i as u64);
                        }
                        (k, k)
                    })
                    .unwrap();
                at += n as u64;
                if n == 0 {
                    break;
                }
            }
            if at == total && s.may_send() {
                s.close();
            }
            while s.can_recv() {
                let n = s.recv_slice(&mut buf).unwrap();
                reply.extend_from_slice(&buf[..n]);
            }
            reply.len() == 9
        });
        let secs = t.elapsed().as_secs_f64();
        assert_eq!(u64::from_be_bytes(reply[..8].try_into().unwrap()), total, "bytes that arrived");
        assert_eq!(reply[8], 1, "content differs");
        self.finish(h);
        total as f64 / 1e6 / secs
    }

    fn download(&mut self, to: IpAddress, total: u64, secs: u64, pause: Duration, mut watch: impl FnMut(&mut Win)) -> f64 {
        let h = self.tcp(to, 19, 256 << 10);
        self.connected(h);
        self.send_all(h, &total.to_be_bytes(), 10);
        let t = Clock::now();
        let mut at = 0u64;
        self.until(secs, "download", |w| {
            watch(w);
            let paused = t.elapsed() < pause;
            let s = w.sock(h);
            while !paused && s.can_recv() {
                let n = s
                    .recv(|b| {
                        for (i, x) in b.iter().enumerate() {
                            assert_eq!(*x, pat(at + i as u64), "content differs at {}", at + i as u64);
                        }
                        (b.len(), b.len())
                    })
                    .unwrap();
                at += n as u64;
            }
            !s.may_recv()
        });
        assert_eq!(at, total, "bytes that arrived");
        let secs = t.elapsed().as_secs_f64();
        self.sock(h).close();
        self.finish(h);
        total as f64 / 1e6 / secs
    }

    /// Waits until a closed connection is over, then forgets it.
    fn finish(&mut self, h: SocketHandle) {
        self.until(20, "closed", |w| matches!(w.sock(h).state(), tcp::State::Closed | tcp::State::TimeWait));
        self.sockets.remove(h);
    }

    fn cost(&self) -> Cost {
        proc::cost(&self.pump)
    }

    fn healthy(&mut self) {
        assert_eq!(self.link.bad, 0, "packets with wrong checksums from the pump");
        assert_eq!(self.seen.bad_hello.load(SeqCst), 0);
        assert!(self.pump.try_wait().unwrap().is_none(), "the pump is gone");
    }
}

mod cases;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let exe = a.get(1).expect("usage: stacktest <pump.exe> <case>...").clone();
    for name in &a[2..] {
        let t = Clock::now();
        cases::run(&exe, name);
        println!("PASS {name} ({:.1} s)", t.elapsed().as_secs_f64());
    }
}
