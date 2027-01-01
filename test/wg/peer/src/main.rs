// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! BoringTun behind a UDP socket on 127.0.0.1, driven by test/wg/run.py:
//! one command per datagram, the answers end with "e".
//!
//! c  server private(32) client public(32) psk(32, zeros: none) under-load(1)
//! N  a datagram from the client        A  an IP packet for the client
//! K  run the timers                    Q  quit
//! Answers: n datagram for the client, p packet that arrived, x error text.
//!
//! wgpeer <port> server <private hex> <client public hex>: a WireGuard server
//! on 127.0.0.1 for test/carry. It sends every packet back with its addresses
//! swapped, except UDP to port 9 (counted), 10 (the answer carries the count
//! and bytes) and 11 (payload: how many packets to send, and their size).

use boringtun::noise::{rate_limiter::RateLimiter, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).expect("usage: wgpeer <port>");
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("cannot bind");
    let args: Vec<String> = std::env::args().collect();
    if args.get(2).map(String::as_str) == Some("server") {
        return server(sock, key_of(&args[3]), key_of(&args[4]));
    }
    let mut tunn: Option<Tunn> = None;
    let mut got = vec![0u8; 70000];
    let mut dst = vec![0u8; 70000];
    let src: IpAddr = Ipv4Addr::LOCALHOST.into();
    let mut index = 1u32;
    println!("ready");
    loop {
        let (n, from) = sock.recv_from(&mut got).expect("recv");
        if n == 0 {
            continue;
        }
        let (cmd, body) = (got[0], &got[1..n]);
        let say = |tag: u8, data: &[u8]| {
            let mut m = vec![tag];
            m.extend_from_slice(data);
            sock.send_to(&m, from).expect("send");
        };
        match cmd {
            b'Q' => {
                say(b'e', &[]);
                return;
            }
            b'c' if body.len() == 97 => {
                let key = |a: usize| -> [u8; 32] { body[a..a + 32].try_into().unwrap() };
                let secret = StaticSecret::from(key(0));
                let limiter = (body[96] == 1).then(|| Arc::new(RateLimiter::new(&PublicKey::from(&secret), 0)));
                let psk = key(64);
                index += 1;
                tunn = Some(Tunn::new(
                    secret,
                    PublicKey::from(key(32)),
                    (psk != [0; 32]).then_some(psk),
                    None,
                    index,
                    limiter,
                ));
            }
            _ => {
                if let Some(t) = tunn.as_mut() {
                    let mut input: &[u8] = body;
                    loop {
                        let r = match cmd {
                            b'N' => t.decapsulate(Some(src), input, &mut dst),
                            b'A' => t.encapsulate(body, &mut dst),
                            _ => t.update_timers(&mut dst),
                        };
                        match r {
                            TunnResult::WriteToNetwork(d) => {
                                say(b'n', d);
                                // after a handshake: ask again with nothing for what was queued
                                if cmd == b'N' {
                                    input = &[];
                                    continue;
                                }
                            }
                            TunnResult::WriteToTunnelV4(p, _) => say(b'p', p),
                            TunnResult::WriteToTunnelV6(p, _) => say(b'p', p),
                            TunnResult::Err(e) => say(b'x', format!("{e:?}").as_bytes()),
                            TunnResult::Done => {}
                        }
                        break;
                    }
                }
            }
        }
        say(b'e', &[]);
    }
}

fn key_of(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex"))
}

/// Sends what the tunnel asks to be sent; what came out of it is returned.
fn take(t: &mut Tunn, sock: &UdpSocket, to: SocketAddr, datagram: &[u8], dst: &mut [u8]) -> Option<Vec<u8>> {
    let mut input = datagram;
    loop {
        match t.decapsulate(Some(to.ip()), input, dst) {
            TunnResult::WriteToNetwork(d) => {
                let _ = sock.send_to(d, to);
                input = &[];
            }
            TunnResult::WriteToTunnelV4(p, _) => return Some(p.to_vec()),
            TunnResult::WriteToTunnelV6(p, _) => return Some(p.to_vec()),
            _ => return None,
        }
    }
}

fn give(t: &mut Tunn, sock: &UdpSocket, to: SocketAddr, packet: &[u8], dst: &mut [u8]) {
    if let TunnResult::WriteToNetwork(d) = t.encapsulate(packet, dst) {
        let _ = sock.send_to(d, to);
    }
}

fn server(sock: UdpSocket, private: [u8; 32], client: [u8; 32]) {
    let mut t = Tunn::new(StaticSecret::from(private), PublicKey::from(client), None, None, 7, None);
    let mut got = vec![0u8; 70000];
    let mut dst = vec![0u8; 70000];
    let mut from: Option<SocketAddr> = None;
    let (mut count, mut bytes) = (0u64, 0u64);
    let mut timers = Instant::now();
    sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
    println!("ready");
    loop {
        if let Ok((n, who)) = sock.recv_from(&mut got) {
            from = Some(who);
            if let Some(mut p) = take(&mut t, &sock, who, &got[..n], &mut dst) {
                // IPv4 header of 20 bytes, then UDP
                let port = if p.len() >= 28 && p[0] == 0x45 && p[9] == 17 { u16::from_be_bytes([p[22], p[23]]) } else { 0 };
                if port == 9 {
                    count += 1;
                    bytes += p.len() as u64;
                    continue;
                }
                if p.len() >= 20 && p[0] >> 4 == 4 {
                    let (a, b): ([u8; 4], [u8; 4]) = (p[12..16].try_into().unwrap(), p[16..20].try_into().unwrap());
                    p[12..16].copy_from_slice(&b);
                    p[16..20].copy_from_slice(&a);
                } else if p.len() >= 40 && p[0] >> 4 == 6 {
                    for i in 0..16 {
                        p.swap(8 + i, 24 + i);
                    }
                }
                if port == 10 {
                    p[28..36].copy_from_slice(&count.to_be_bytes());
                    p[36..44].copy_from_slice(&bytes.to_be_bytes());
                    give(&mut t, &sock, who, &p, &mut dst);
                } else if port == 11 {
                    let packets = u32::from_be_bytes(p[28..32].try_into().unwrap());
                    let size = u16::from_be_bytes(p[32..34].try_into().unwrap()) as usize;
                    p.resize(size, 0);
                    p[2..4].copy_from_slice(&(size as u16).to_be_bytes());
                    for i in 0..packets {
                        give(&mut t, &sock, who, &p, &mut dst);
                        // loopback drops what is not taken in time
                        if i % 32 == 31 {
                            let until = Instant::now() + Duration::from_micros(100);
                            while Instant::now() < until {}
                        }
                    }
                } else {
                    give(&mut t, &sock, who, &p, &mut dst);
                }
            }
        }
        if timers.elapsed() >= Duration::from_millis(100) {
            timers = Instant::now();
            if let (Some(who), TunnResult::WriteToNetwork(d)) = (from, t.update_timers(&mut dst)) {
                let _ = sock.send_to(d, who);
            }
        }
    }
}
