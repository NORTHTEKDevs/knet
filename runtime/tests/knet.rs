// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! The network natives knet is built on: limits, pinning, half-close, close
//! from another thread, chosen source addresses, UDP corner cases.
#![cfg(feature = "tls")]
use kryos_stdlib_native::{net::*, tls::*, udp::*};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use std::{fs, thread};

type Addr = [u8; 16];

fn a16(s: &str) -> Addr {
    match s.parse::<IpAddr>().unwrap() {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    }
}
fn ptr(a: &Addr) -> i64 {
    a.as_ptr() as i64
}
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs)).unwrap_or_else(|_| panic!("stuck or failed: {what}"))
}

/// A listener on `ip` (None: every address) and its port.
fn listen(ip: Option<&str>) -> (i64, i64) {
    let a = ip.map(a16);
    let l = unsafe { kryos_tcp_listen_addr(a.as_ref().map_or(0, ptr), 0, 64) };
    assert!(l > 0);
    (l, unsafe { kryos_tcp_names(l, 0, 0) } >> 16)
}
fn connect(ip: &str, port: i64, src: Option<&str>) -> i64 {
    let (to, src) = (a16(ip), src.map(a16));
    unsafe { kryos_tcp_connect_addr(ptr(&to), port, src.as_ref().map_or(0, ptr), 5000) }
}
fn tcp_pair() -> (i64, i64) {
    let (l, port) = listen(Some("127.0.0.1"));
    let c = connect("127.0.0.1", port, None);
    let s = kryos_tcp_accept(l);
    assert!(c > 0 && s > 0);
    kryos_socket_close(l);
    (c, s)
}

struct Identity {
    dir: std::path::PathBuf,
    cfg: i64,
    pin: [u8; 32],
}
fn identity(name: &str) -> Identity {
    let dir = std::env::temp_dir().join(format!("kryos-knet-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let d = dir.to_str().unwrap().to_string();
    assert_eq!(unsafe { kryos_tls_identity(d.as_ptr() as i64, d.len() as i64) }, 1);
    assert_eq!(unsafe { kryos_tls_identity(d.as_ptr() as i64, d.len() as i64) }, 0);
    let (c, k) = (format!("{d}/cert.pem"), format!("{d}/key.pem"));
    let cfg = unsafe { kryos_tls_server_config(c.as_ptr(), c.len(), k.as_ptr(), k.len()) };
    assert!(cfg > 0);
    let mut pin = [0u8; 32];
    assert_eq!(unsafe { kryos_tls_fingerprint(c.as_ptr() as i64, c.len() as i64, pin.as_mut_ptr() as i64) }, 1);
    Identity { dir, cfg, pin }
}
impl Drop for Identity {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn pin_connect(port: i64, pin: &[u8; 32], limit: i64) -> i64 {
    let to = a16("127.0.0.1");
    unsafe { kryos_tls_connect_pin(ptr(&to), port, pin.as_ptr() as i64, 0, limit) }
}
fn tls_pair(id: &Identity) -> (i64, i64) {
    let (l, port) = listen(Some("127.0.0.1"));
    let cfg = id.cfg;
    let s = thread::spawn(move || unsafe { kryos_tls_accept_within(kryos_tcp_accept(l), cfg, 5000) });
    let c = pin_connect(port, &id.pin, 5000);
    let s = s.join().unwrap();
    assert!(c > 0 && s > 0, "client {c} server {s}");
    kryos_socket_close(l);
    (c, s)
}

/// The same calls for both kinds of connection.
#[derive(Clone, Copy)]
struct Kind {
    send: fn(i64, &[u8]) -> i64,
    recv: fn(i64, &mut [u8], i64) -> i64,
    finish: fn(i64) -> i64,
    close: fn(i64),
}
const TCP: Kind = Kind {
    send: |fd, d| kryos_tcp_send(fd, d.as_ptr(), d.len()),
    recv: |fd, b, ms| unsafe { kryos_tcp_recv_within(fd, b.as_mut_ptr() as i64, b.len() as i64, ms) },
    finish: |fd| kryos_tcp_finish(fd),
    close: |fd| {
        kryos_socket_close(fd);
    },
};
const TLS: Kind = Kind {
    send: |fd, d| unsafe { kryos_tls_send(fd, d.as_ptr(), d.len()) },
    recv: |fd, b, ms| unsafe { kryos_tls_recv_within(fd, b.as_mut_ptr() as i64, b.len() as i64, ms) },
    finish: |fd| kryos_tls_finish(fd),
    close: |fd| unsafe {
        kryos_tls_close(fd);
    },
};

fn recv_to_end(k: Kind, fd: i64) -> Vec<u8> {
    let (mut all, mut b) = (Vec::new(), vec![0u8; 65536]);
    loop {
        let n = (k.recv)(fd, &mut b, 5000);
        assert!(n >= 0, "recv {n} after {}", all.len());
        if n == 0 {
            return all;
        }
        all.extend_from_slice(&b[..n as usize]);
    }
}

/// `first` stops sending; the other direction keeps going and then ends too.
fn half_close(k: Kind, first: i64, second: i64) {
    let mut b = [0u8; 16];
    assert_eq!((k.send)(first, b"one"), 3);
    assert_eq!((k.finish)(first), 0);
    assert_eq!(recv_to_end(k, second), b"one");
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 >> 3) as u8).collect();
    let copy = big.clone();
    let sender = thread::spawn(move || {
        assert_eq!((k.send)(second, &copy), copy.len() as i64);
        assert_eq!((k.finish)(second), 0);
    });
    assert!(recv_to_end(k, first) == big);
    sender.join().unwrap();
    assert_eq!((k.send)(first, b"late"), -1);
    assert_eq!((k.recv)(first, &mut b, 1000), 0);
    (k.close)(first);
    (k.close)(second);
}

fn limit_then_more(k: Kind, a: i64, b: i64) {
    let mut buf = [0u8; 16];
    for _ in 0..2 {
        let start = Instant::now();
        assert_eq!((k.recv)(a, &mut buf, 300), -2);
        let took = start.elapsed().as_millis();
        assert!((290..700).contains(&took), "{took} ms");
    }
    assert_eq!((k.send)(b, b"still"), 5);
    assert_eq!((k.recv)(a, &mut buf, 2000), 5);
    assert_eq!(&buf[..5], b"still");
}

/// One thread blocked in send, one in recv, a third closes.
fn close_under_both(k: Kind, a: i64, b: i64, other: (i64, i64)) {
    let (tx, rx) = mpsc::channel();
    let t1 = tx.clone();
    thread::spawn(move || {
        // The peer never reads, so this fills every buffer and blocks.
        let big = vec![7u8; 1 << 20];
        let mut sent = 0;
        while (k.send)(a, &big) == big.len() as i64 {
            sent += 1;
            assert!(sent < 1000);
        }
        t1.send("send").unwrap();
    });
    thread::spawn(move || {
        let mut buf = [0u8; 16];
        let n = (k.recv)(a, &mut buf, 0);
        assert!(n <= 0, "{n}");
        tx.send("recv").unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(800)).is_err(), "nothing was blocked");
    let start = Instant::now();
    (k.close)(a);
    let mut woke = [rx.recv_timeout(Duration::from_secs(3)), rx.recv_timeout(Duration::from_secs(3))]
        .map(|r| r.expect("a thread stayed blocked"));
    woke.sort();
    assert_eq!(woke, ["recv", "send"]);
    assert!(start.elapsed() < Duration::from_millis(1500), "{:?}", start.elapsed());
    let mut buf = [0u8; 16];
    assert_eq!((k.recv)(a, &mut buf, 100), -1);
    assert_eq!((k.send)(other.0, b"ok"), 2);
    assert_eq!((k.recv)(other.1, &mut buf, 2000), 2);
    (k.close)(b);
}

#[test]
fn tcp_half_close_both_ways() {
    within(30, "tcp half close", || {
        let (c, s) = tcp_pair();
        half_close(TCP, c, s);
        let (c, s) = tcp_pair();
        half_close(TCP, s, c);
    });
}
#[test]
fn tls_half_close_both_ways() {
    within(30, "tls half close", || {
        let id = identity("half");
        let (c, s) = tls_pair(&id);
        half_close(TLS, c, s);
        let (c, s) = tls_pair(&id);
        half_close(TLS, s, c);
    });
}
#[test]
fn recv_limit_is_on_time_and_harmless() {
    within(20, "limits", || {
        let (c, s) = tcp_pair();
        limit_then_more(TCP, c, s);
        let id = identity("limit");
        let (c, s) = tls_pair(&id);
        limit_then_more(TLS, c, s);
        limit_then_more(TLS, s, c);
    });
}
#[test]
fn tcp_close_wakes_sender_and_receiver() {
    within(20, "tcp close", || {
        let (c, s) = tcp_pair();
        close_under_both(TCP, c, s, tcp_pair());
    });
}
#[test]
fn tls_close_wakes_sender_and_receiver() {
    within(20, "tls close", || {
        let id = identity("close");
        let (c, s) = tls_pair(&id);
        close_under_both(TLS, c, s, tls_pair(&id));
    });
}

#[test]
fn a_send_limit_ends_a_send_nobody_reads() {
    within(20, "send limit", || {
        let (c, _s) = tcp_pair();
        assert_eq!(kryos_tcp_tune(c, 500, 30), 0);
        let big = vec![1u8; 1 << 20];
        let start = Instant::now();
        let mut n = 0;
        while kryos_tcp_send(c, big.as_ptr(), big.len()) == big.len() as i64 {
            n += 1;
            assert!(n < 1000);
        }
        assert!(start.elapsed() < Duration::from_secs(5));
    });
}

/// A stranger who trickles its hello is gone at the limit.
#[test]
fn slow_handshake_is_cut_at_the_limit() {
    within(20, "slow handshake", || {
        let id = identity("slow");
        for (gap, limit) in [(1000u64, 3000i64), (20, 1500)] {
            let (l, port) = listen(Some("127.0.0.1"));
            let trickle = thread::spawn(move || {
                let mut s = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
                // A handshake record that says 16,000 bytes are coming.
                let hello = [0x16u8, 3, 1, 0x3e, 0x80, 1, 0, 0x3e, 0x7c];
                let start = Instant::now();
                for i in 0.. {
                    if s.write_all(&[*hello.get(i).unwrap_or(&0)]).is_err() {
                        break;
                    }
                    s.set_read_timeout(Some(Duration::from_millis(gap))).unwrap();
                    match s.read(&mut [0u8; 64]) {
                        Ok(0) => break,
                        Err(e) if !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                        _ => {}
                    }
                    assert!(start.elapsed() < Duration::from_secs(10), "never cut off");
                }
                start.elapsed()
            });
            let fd = kryos_tcp_accept(l);
            let start = Instant::now();
            assert_eq!(unsafe { kryos_tls_accept_within(fd, id.cfg, limit) }, -1);
            let took = start.elapsed().as_millis() as i64;
            assert!((limit - 100..limit + 600).contains(&took), "gap {gap}: {took} ms");
            assert!(trickle.join().unwrap() < Duration::from_millis(limit as u64 + gap + 1500));
        }
    });
}

/// A server full of idle strangers makes room by closing one of them, also while
/// that one is still in its handshake.
#[test]
fn closing_a_connection_ends_its_handshake() {
    within(20, "close during a handshake", || {
        let id = identity("cut");
        let (l, port) = listen(Some("127.0.0.1"));
        let idle = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
        let fd = kryos_tcp_accept(l);
        let cfg = id.cfg;
        let waiting = thread::spawn(move || {
            let start = Instant::now();
            (unsafe { kryos_tls_accept_within(fd, cfg, 10_000) }, start.elapsed())
        });
        thread::sleep(Duration::from_millis(300));
        assert_eq!(kryos_socket_close(fd), 0, "the handle must still be there");
        let (got, took) = waiting.join().unwrap();
        assert_eq!(got, -1);
        assert!(took < Duration::from_millis(1500), "{took:?}");
        drop(idle);

        // One that got through is no longer reachable by its old handle.
        let pin = id.pin;
        let client = thread::spawn(move || pin_connect(port, &pin, 5000));
        let fd = kryos_tcp_accept(l);
        let server = unsafe { kryos_tls_accept_within(fd, cfg, 5000) };
        let client = client.join().unwrap();
        assert!(server > 0 && client > 0);
        assert_eq!(kryos_socket_close(fd), -1);
        let mut b = [0u8; 4];
        unsafe {
            assert_eq!(kryos_tls_send(client, b"ping".as_ptr(), 4), 4);
            assert_eq!(kryos_tls_recv(server, b.as_mut_ptr(), 4), 4);
        }
        assert_eq!(&b, b"ping");
        unsafe {
            kryos_tls_close(client);
            kryos_tls_close(server);
        }
        kryos_socket_close(l);
    });
}

/// Anyone who connects can read the certificate, so it must not say what this is.
#[test]
fn the_certificate_names_nothing() {
    let id = identity("nameless");
    let pem = fs::read(id.dir.join("cert.pem")).unwrap();
    let cert = rustls_pemfile::certs(&mut pem.as_slice()).next().unwrap().unwrap();
    for word in ["knet", "rcgen", "kryos"] {
        assert!(!cert.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word.as_bytes())), "{word}");
    }
}

/// For limits and intervals: setting the computer's clock must not touch it.
#[test]
fn the_steady_clock_measures_time() {
    use kryos_stdlib_native::datetime::kryos_time_steady_millis as steady;
    let first = steady();
    // Programs use 0 for "never", so it must look long ago from the start.
    assert!(first >= 1_000_000_000);
    thread::sleep(Duration::from_millis(120));
    assert!((110..1500).contains(&(steady() - first)));
    let mut last = steady();
    for _ in 0..10_000 {
        let now = steady();
        assert!(now >= last);
        last = now;
    }
}

/// Also the client's limit: a server that accepts and says nothing.
#[test]
fn connect_pin_gives_up_on_a_silent_server() {
    within(20, "silent server", || {
        let (l, port) = listen(Some("127.0.0.1"));
        let start = Instant::now();
        assert_eq!(pin_connect(port, &[0; 32], 700), -2);
        assert!((600..1600).contains(&start.elapsed().as_millis()), "{:?}", start.elapsed());
        kryos_socket_close(l);
        assert_eq!(pin_connect(port, &[0; 32], 5000), -1, "nobody listening");
    });
}

/// Serves `cert`, signs with `key`, whether or not they belong together.
#[derive(Debug)]
struct Claims(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for Claims {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}
fn serve_once(cert: rustls::pki_types::CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>) -> u16 {
    let provider = rustls::crypto::ring::default_provider();
    let key = provider.key_provider.load_private_key(key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Claims(Arc::new(rustls::sign::CertifiedKey::new(vec![cert], key)))));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut tcp, _) = l.accept().unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        while s.is_handshaking() {
            if s.complete_io(&mut tcp).is_err() {
                return;
            }
        }
        thread::sleep(Duration::from_millis(500));
    });
    port
}

#[test]
fn only_the_pinned_certificate_and_only_with_its_key() {
    within(20, "pinning", || {
        let id = identity("pin");
        let other = identity("pin-other");
        let pem = |i: &Identity, f: &str| fs::read(i.dir.join(f)).unwrap();
        let cert = |i: &Identity| rustls_pemfile::certs(&mut pem(i, "cert.pem").as_slice()).next().unwrap().unwrap();
        let key = |i: &Identity| rustls_pemfile::private_key(&mut pem(i, "key.pem").as_slice()).unwrap().unwrap();

        let honest = serve_once(cert(&id), key(&id));
        assert!(pin_connect(honest as i64, &id.pin, 5000) > 0);
        // The right certificate, somebody else's key: the signature is checked.
        let thief = serve_once(cert(&id), key(&other));
        assert_eq!(pin_connect(thief as i64, &id.pin, 5000), -5);
        // A certificate that is not the pinned one.
        let stranger = serve_once(cert(&other), key(&other));
        assert_eq!(pin_connect(stranger as i64, &id.pin, 5000), -4);
    });
}

#[cfg(windows)]
#[test]
fn the_key_file_is_for_its_owner_only() {
    let id = identity("acl");
    let out = std::process::Command::new("icacls").arg(id.dir.join("key.pem")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let entries: Vec<&str> = text.lines().filter(|l| l.contains(":(")).collect();
    assert_eq!(entries.len(), 1, "{text}");
    assert!(entries[0].contains("OWNER RIGHTS:(F)"), "{text}");
    assert!(fs::read_to_string(id.dir.join("key.pem")).unwrap().contains("PRIVATE KEY"));
}

fn peer_of(s: i64) -> Addr {
    let mut peer = [0u8; 16];
    assert!(unsafe { kryos_tcp_names(s, 0, peer.as_mut_ptr() as i64) } > 0);
    peer
}

#[test]
fn the_chosen_source_address_is_used() {
    within(20, "source", || {
        let (l, port) = listen(None);
        // IPv4 on the dual-stack listener arrives in mapped form. 127.0.0.2 is
        // not what the system would pick, except on systems without it.
        let src = if cfg!(target_os = "macos") { "127.0.0.1" } else { "127.0.0.2" };
        let c = connect("127.0.0.1", port, Some(src));
        assert!(c > 0, "{c}");
        assert_eq!(peer_of(kryos_tcp_accept(l)), a16(src));
        let c = connect("::1", port, Some("::1"));
        assert!(c > 0, "{c}");
        assert_eq!(peer_of(kryos_tcp_accept(l)), a16("::1"));
        assert_eq!(connect("::1", port, Some("2001:db8::77")), -3, "an address this machine does not hold");
        assert_eq!(connect("127.0.0.1", port, Some("::1")), -3, "wrong family");

        // Two of this machine's own IPv6 addresses, where it has two: one to
        // go to, the other to come from.
        let own: Vec<std::net::Ipv6Addr> = std::net::ToSocketAddrs::to_socket_addrs(&(hostname().as_str(), 0))
            .map(|i| i.filter_map(|a| match a.ip() {
                IpAddr::V6(v) if (v.segments()[0] & 0xe000) == 0x2000 || (v.segments()[0] & 0xfe00) == 0xfc00 => Some(v),
                _ => None,
            }).collect())
            .unwrap_or_default();
        if own.len() < 2 {
            println!("only {} global IPv6 addresses here: two-address check skipped", own.len());
            return;
        }
        for from in own.iter().take(3).skip(1) {
            let c = connect(&own[0].to_string(), port, Some(&from.to_string()));
            assert!(c > 0, "{c}");
            assert_eq!(peer_of(kryos_tcp_accept(l)), from.octets());
        }
        println!("checked with {} own IPv6 addresses", own.len().min(3));
    });
}
fn hostname() -> String {
    String::from_utf8_lossy(&std::process::Command::new("hostname").output().unwrap().stdout).trim().to_string()
}

fn udp(ip: Option<&str>) -> (i64, i64) {
    let a = ip.map(a16);
    // There is no udp names call, so try ports until one is free. Never the
    // same one twice: Windows lets 127.0.0.1 bind over an "every address" one.
    static NEXT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(23000);
    loop {
        let port = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fd = unsafe { kryos_udp_open(a.as_ref().map_or(0, ptr), port) };
        if fd > 0 {
            return (fd, port);
        }
    }
}
fn udp_send(fd: i64, ip: &str, port: i64, data: &[u8]) -> i64 {
    let to = a16(ip);
    let p = if data.is_empty() { 0 } else { data.as_ptr() as i64 };
    unsafe { kryos_udp_send(fd, ptr(&to), port, p, data.len() as i64) }
}
/// (result, data, sender address, sender port)
fn udp_recv(fd: i64, ms: i64) -> (i64, Vec<u8>, Addr, i64) {
    let mut buf = vec![0u8; 70_000];
    let mut from = [0u8; 24];
    let n = unsafe { kryos_udp_recv(fd, buf.as_mut_ptr() as i64, buf.len() as i64, from.as_mut_ptr() as i64, ms) };
    buf.truncate(n.max(0) as usize);
    (n, buf, from[..16].try_into().unwrap(), i64::from_ne_bytes(from[16..].try_into().unwrap()))
}

#[test]
fn udp_corner_cases() {
    within(20, "udp", || {
        let (server, sport) = udp(None);
        let (client, cport) = udp(None);
        assert_eq!(udp_send(client, "127.0.0.1", sport, b""), 0);
        assert_eq!(udp_recv(server, 2000), (0, vec![], a16("127.0.0.1"), cport));
        let big: Vec<u8> = (0..65_000u32).map(|i| (i % 251) as u8).collect();
        for ip in ["127.0.0.1", "::1"] {
            assert_eq!(udp_send(client, ip, sport, &big), 65_000);
            let (n, data, from, port) = udp_recv(server, 2000);
            assert_eq!((n, from, port), (65_000, a16(ip), cport));
            assert!(data == big);
        }
        // Nobody on this port: Windows reports the ICMP answer on the sender.
        let (gone, gport) = udp(Some("127.0.0.1"));
        assert_eq!(kryos_udp_close(gone), 0);
        assert_eq!(udp_send(client, "127.0.0.1", gport, b"anyone?"), 7);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(udp_recv(client, 300).0, -2);
        assert_eq!(udp_send(client, "127.0.0.1", sport, b"still here"), 10);
        assert_eq!(udp_recv(server, 2000).1, b"still here");
        assert_eq!(udp_send(server, "127.0.0.1", cport, b"yes"), 3);
        assert_eq!(udp_recv(client, 2000).1, b"yes");
        // Closing wakes a reader, and the number is not used again.
        let reader = thread::spawn(move || udp_recv(client, 0).0);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(kryos_udp_close(client), 0);
        assert_eq!(reader.join().unwrap(), -1);
        assert_eq!(kryos_udp_close(client), -1);
        assert!(udp(None).0 > server.max(client));
    });
}

#[test]
fn closing_a_listener_wakes_accept() {
    within(10, "listener", || {
        let (l, _) = listen(None);
        let a = thread::spawn(move || kryos_tcp_accept(l));
        thread::sleep(Duration::from_millis(200));
        assert_eq!(kryos_socket_close(l), 0);
        assert_eq!(a.join().unwrap(), -1);
    });
}

#[derive(Debug)]
struct AnyCertificate;
impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256, rustls::SignatureScheme::ED25519]
    }
}

/// Does a client that speaks only `version` get through the handshake?
fn speaks(cfg: i64, version: &'static rustls::SupportedProtocolVersion) -> bool {
    let (l, port) = listen(Some("127.0.0.1"));
    let server = thread::spawn(move || unsafe { kryos_tls_accept_within(kryos_tcp_accept(l), cfg, 5000) });
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[version])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    let mut c = rustls::ClientConnection::new(Arc::new(config), "knet".try_into().unwrap()).unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let client = c.complete_io(&mut s).is_ok() && !c.is_handshaking();
    let server = server.join().unwrap();
    if server > 0 {
        unsafe { kryos_tls_close(server) };
    }
    kryos_socket_close(l);
    assert_eq!(client, server > 0);
    client
}

#[test]
fn a_server_can_insist_on_tls_1_3() {
    let id = identity("only13");
    let d = id.dir.to_str().unwrap().to_string();
    let (c, k) = (format!("{d}/cert.pem"), format!("{d}/key.pem"));
    let only13 = unsafe { kryos_tls_server_config13(c.as_ptr() as i64, c.len() as i64, k.as_ptr() as i64, k.len() as i64) };
    assert!(only13 > 0);
    assert!(speaks(only13, &rustls::version::TLS13));
    assert!(!speaks(only13, &rustls::version::TLS12));
    // the usual settings still take both, so the refusal above is the setting's
    assert!(speaks(id.cfg, &rustls::version::TLS12));
}

/// Windows keeps at most 200 waiting connections unless asked in its own way.
#[test]
fn a_long_queue_of_waiting_connections_is_as_long_as_asked() {
    let to = a16("127.0.0.1");
    let l = unsafe { kryos_tcp_listen_addr(ptr(&to), 0, 512) };
    let port = unsafe { kryos_tcp_names(l, 0, 0) } >> 16;
    let mut waiting = Vec::new();
    for i in 0..400 {
        let c = connect("127.0.0.1", port, None);
        assert!(c > 0, "connection {i}: {c}");
        waiting.push(c);
    }
    kryos_socket_close(l);
    for c in waiting {
        kryos_socket_close(c);
    }
}
