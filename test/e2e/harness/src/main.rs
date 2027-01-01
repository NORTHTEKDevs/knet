// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Plays Windows (a real TCP: smoltcp) over pump.exe's UDP test device and takes
// commands on standard input, one a line. Usage: linkharness <pump> <port> <secret>
#[allow(dead_code)]
#[path = "../../../stack/harness/src/link.rs"]
mod link;

use link::Link;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::io::BufRead;
use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant as Clock};

struct Win {
    iface: Interface,
    sockets: SocketSet<'static>,
    link: Link,
    pump: Child,
    port: u16,
    t0: Clock,
}

fn pat(i: u64) -> u8 {
    (i.wrapping_mul(31) ^ (i >> 8).wrapping_mul(7) ^ (i >> 17)) as u8
}

impl Win {
    fn step(&mut self) {
        let before = (self.link.got, self.link.sent);
        self.link.budget = 64;
        let now = Instant::from_micros(self.t0.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        if (self.link.got, self.link.sent) == before {
            self.link.wait(1);
        }
    }

    fn until(&mut self, secs: u64, mut f: impl FnMut(&mut Win) -> bool) -> bool {
        let t = Clock::now();
        while !f(self) {
            self.step();
            if t.elapsed() > Duration::from_secs(secs) || self.pump.try_wait().unwrap().is_some() {
                return false;
            }
        }
        true
    }

    fn tcp(&mut self, to: IpEndpoint) -> SocketHandle {
        self.port = if self.port > 65500 { 20000 } else { self.port + 1 };
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 65536]), tcp::SocketBuffer::new(vec![0; 65536]));
        s.connect(self.iface.context(), to, self.port).unwrap();
        self.sockets.add(s)
    }

    /// Sends n pattern bytes, ends its half, reads the echo to the end.
    fn echo(&mut self, to: IpEndpoint, n: usize) -> String {
        let h = self.tcp(to);
        let data: Vec<u8> = (0..n as u64).map(pat).collect();
        let mut at = 0;
        let mut got = Vec::new();
        let mut closed = false;
        let mut reset = false;
        let done = self.until(30, |w| {
            let s = w.sockets.get_mut::<tcp::Socket>(h);
            if s.state() == tcp::State::Closed && got.len() < n {
                reset = true;
                return true;
            }
            while at < n && s.can_send() {
                at += s.send_slice(&data[at..]).unwrap();
            }
            if at == n && !closed && s.may_send() {
                s.close();
                closed = true;
            }
            let mut buf = [0u8; 16384];
            while s.can_recv() {
                let k = s.recv_slice(&mut buf).unwrap();
                got.extend_from_slice(&buf[..k]);
            }
            closed && !s.may_recv() && s.state() != tcp::State::SynSent
        });
        if done && !reset {
            self.until(10, |w| matches!(w.sockets.get::<tcp::Socket>(h).state(), tcp::State::Closed | tcp::State::TimeWait));
        }
        self.sockets.get_mut::<tcp::Socket>(h).abort();
        self.step();
        self.sockets.remove(h);
        if reset {
            "reset".into()
        } else if !done {
            format!("timeout after {} of {n}", got.len())
        } else if got != data {
            format!("differs ({} of {n})", got.len())
        } else {
            "ok".into()
        }
    }

    fn udp(&mut self, from: u16) -> SocketHandle {
        let buf = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 65536]);
        let mut s = udp::Socket::new(buf(), buf());
        s.bind(from).unwrap();
        self.sockets.add(s)
    }

    fn exchange(&mut self, h: SocketHandle, to: IpEndpoint, data: &[u8]) -> Option<Vec<u8>> {
        self.sockets.get_mut::<udp::Socket>(h).send_slice(data, to).unwrap();
        let mut got = None;
        self.until(10, |w| {
            let s = w.sockets.get_mut::<udp::Socket>(h);
            if s.can_recv() {
                got = Some(s.recv().unwrap().0.to_vec());
            }
            got.is_some()
        });
        got
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mine = sock.local_addr().unwrap().port();
    let theirs = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    sock.connect(("127.0.0.1", theirs)).unwrap();
    let mut link = Link::new(sock);
    let pump = Command::new(&a[1])
        .args(["pump", &a[2], &a[3], "--udp", &theirs.to_string(), &mine.to_string()])
        .creation_flags(0x0800_0000)
        .spawn()
        .expect("pump did not start");
    std::thread::sleep(Duration::from_millis(150));
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::from_millis(0));
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(10, 99, 0, 2), 24)).unwrap();
        a.push(IpCidr::new(IpAddress::v6(0xfd6b, 0x6e65, 0x7400, 0, 0, 0, 0, 2), 64)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 99, 0, 1)).unwrap();
    iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0xfd6b, 0x6e65, 0x7400, 0, 0, 0, 0, 1)).unwrap();
    let mut w = Win { iface, sockets: SocketSet::new(vec![]), link, pump, port: 30000, t0: Clock::now() };
    let dns_to: IpEndpoint = (IpAddress::v4(10, 99, 0, 1), 53).into();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let p: Vec<&str> = line.split(' ').collect();
        let out = match p[0] {
            // tcp <ip:port> <bytes> <times>
            "tcp" => {
                let to: std::net::SocketAddrV4 = p[1].parse().unwrap();
                let to: IpEndpoint = (IpAddress::Ipv4(*to.ip()), to.port()).into();
                let n: usize = p[2].parse().unwrap();
                let times: usize = p[3].parse().unwrap();
                let mut ok = 0;
                let mut last = String::new();
                for _ in 0..times {
                    last = w.echo(to, n);
                    if last != "ok" {
                        break;
                    }
                    ok += 1;
                }
                format!("{ok} {last}")
            }
            // get <ip:port or [ip6]:port> <host>: one plain web request, the first line back
            "get" => {
                let to: std::net::SocketAddr = p[1].parse().unwrap();
                let to: IpEndpoint = (IpAddress::from(to.ip()), to.port()).into();
                let m = format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", p[2]);
                let h = w.tcp(to);
                let mut sent = false;
                let mut got = Vec::new();
                w.until(15, |w| {
                    let s = w.sockets.get_mut::<tcp::Socket>(h);
                    if !sent && s.may_send() && s.can_send() {
                        s.send_slice(m.as_bytes()).unwrap();
                        sent = true;
                    }
                    let mut buf = [0u8; 16384];
                    while s.can_recv() {
                        let k = s.recv_slice(&mut buf).unwrap();
                        got.extend_from_slice(&buf[..k]);
                    }
                    got.contains(&b'\n') || (sent && !s.may_recv() && s.state() != tcp::State::SynSent)
                });
                w.sockets.get_mut::<tcp::Socket>(h).abort();
                w.step();
                w.sockets.remove(h);
                String::from_utf8_lossy(&got).lines().next().unwrap_or("none").to_string()
            }
            // udp <ip:port> <sizes,..>
            "udp" => {
                let to: std::net::SocketAddrV4 = p[1].parse().unwrap();
                let to: IpEndpoint = (IpAddress::Ipv4(*to.ip()), to.port()).into();
                w.port += 1;
                let h = w.udp(w.port);
                let mut out = Vec::new();
                for n in p[2].split(',') {
                    let data: Vec<u8> = (0..n.parse::<u64>().unwrap()).map(pat).collect();
                    out.push(match w.exchange(h, to, &data) {
                        Some(g) if g == data => "ok",
                        Some(_) => "differs",
                        None => "none",
                    });
                }
                w.sockets.remove(h);
                out.join(" ")
            }
            // dns <hex query>: over UDP to the adapter's address
            "dns" => {
                w.port += 1;
                let h = w.udp(w.port);
                let r = w.exchange(h, dns_to, &bytes(p[1]));
                w.sockets.remove(h);
                r.map(|b| hex(&b)).unwrap_or_else(|| "none".into())
            }
            // dnstcp <hex query>
            "dnstcp" => {
                let q = bytes(p[1]);
                let mut m = (q.len() as u16).to_be_bytes().to_vec();
                m.extend_from_slice(&q);
                if let Some(x) = p.get(2) {
                    w.port = x.parse::<u16>().unwrap() - 1;
                }
                let h = w.tcp(dns_to);
                let mut sent = false;
                let mut got = Vec::new();
                w.until(10, |w| {
                    let s = w.sockets.get_mut::<tcp::Socket>(h);
                    if !sent && s.may_send() && s.can_send() {
                        s.send_slice(&m).unwrap();
                        sent = true;
                    }
                    let mut buf = [0u8; 16384];
                    while s.can_recv() {
                        let k = s.recv_slice(&mut buf).unwrap();
                        got.extend_from_slice(&buf[..k]);
                    }
                    got.len() >= 2 && got.len() >= 2 + u16::from_be_bytes([got[0], got[1]]) as usize
                });
                w.sockets.get_mut::<tcp::Socket>(h).abort();
                w.step();
                w.sockets.remove(h);
                if got.len() > 2 { hex(&got[2..]) } else { "none".into() }
            }
            _ => break,
        };
        println!("{out}");
    }
    let _ = w.pump.kill();
    let _ = w.pump.wait();
}
