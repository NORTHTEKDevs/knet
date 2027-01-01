// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! TLS connections must not block each other, and one connection must carry
//! traffic both ways at once. Before the per-connection locks, a single recv
//! held the global table lock and froze every other TLS call in the process.
#![cfg(feature = "tls")]
use kryos_stdlib_native::{net::*, tls::*};
mod certs;
use certs::fixture;
use std::{sync::mpsc, thread, time::Duration};

fn port_of(l: &std::net::TcpListener) -> u16 { l.local_addr().unwrap().port() }
fn connect(port: u16, ca: &str) -> i64 {
    let (h, ca) = ("127.0.0.1", fixture(ca));
    unsafe { kryos_tls_connect_ca(h.as_ptr(), h.len(), port, ca.as_ptr(), ca.len()) }
}
/// A listener on a free port, and a server TLS config.
fn listen() -> (i64, i64, u16) {
    let port = port_of(&std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let h = "127.0.0.1";
    let l = kryos_tcp_bind(h.as_ptr(), h.len(), port);
    assert!(l > 0);
    let (c, k) = (fixture("server.pem"), fixture("server.key"));
    let cfg = unsafe { kryos_tls_server_config(c.as_ptr(), c.len(), k.as_ptr(), k.len()) };
    assert!(cfg > 0);
    (l, cfg, port)
}
fn pair() -> (i64, i64) {
    let (l, cfg, port) = listen();
    let s = thread::spawn(move || unsafe { kryos_tls_accept(kryos_tcp_accept(l), cfg) });
    let c = connect(port, "ca.pem");
    let s = s.join().unwrap();
    assert!(c > 0 && s > 0, "client {c} server {s}");
    (c, s)
}
fn send_all(fd: i64, d: &[u8]) {
    let mut o = 0;
    while o < d.len() { let n = unsafe { kryos_tls_send(fd, d[o..].as_ptr(), d.len() - o) }; assert!(n > 0); o += n as usize; }
}
fn recv_exact(fd: i64, want: usize) -> Vec<u8> {
    let (mut out, mut b) = (vec![], vec![0u8; 65536]);
    while out.len() < want { let n = unsafe { kryos_tls_recv(fd, b.as_mut_ptr(), b.len()) }; assert!(n > 0, "recv {n} after {}", out.len()); out.extend_from_slice(&b[..n as usize]); }
    out
}
fn within<T: Send + 'static>(secs: u64, what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(f()); });
    rx.recv_timeout(Duration::from_secs(secs)).unwrap_or_else(|_| panic!("stuck: {what}"))
}

#[test]
fn a_waiting_connection_does_not_block_another() {
    within(15, "second connection", || {
        let (idle, _idle_srv) = pair();
        thread::spawn(move || { let mut b = [0u8; 8]; unsafe { kryos_tls_recv(idle, b.as_mut_ptr(), 8) } });
        thread::sleep(Duration::from_millis(200));
        let (c, s) = pair();
        send_all(c, b"ping"); assert_eq!(recv_exact(s, 4), b"ping");
    });
}
#[test]
fn heavy_traffic_both_ways_at_once() {
    within(60, "duplex", || {
        let (c, s) = pair();
        let mk = |k: u32| (0..8_000_000u32).map(|i| (i.wrapping_mul(k) >> 7) as u8).collect::<Vec<u8>>();
        let (up, down) = (mk(2654435761), mk(40503));
        let (u2, d2) = (up.clone(), down.clone());
        let hs = [thread::spawn(move || send_all(c, &u2)), thread::spawn(move || send_all(s, &d2))];
        let r = thread::spawn(move || recv_exact(s, 8_000_000));
        assert!(recv_exact(c, 8_000_000) == down); assert!(r.join().unwrap() == up);
        for h in hs { h.join().unwrap(); }
    });
}
#[test]
fn closing_wakes_a_blocked_reader_on_both_ends() {
    within(15, "close", || {
        let (c, s) = pair();
        let read = |fd: i64| thread::spawn(move || { let mut b = [0u8; 8]; unsafe { kryos_tls_recv(fd, b.as_mut_ptr(), 8) } });
        let (a, b) = (read(c), read(s));
        thread::sleep(Duration::from_millis(200));
        assert_eq!(unsafe { kryos_tls_close(c) }, 0);
        assert!(a.join().unwrap() <= 0); assert_eq!(b.join().unwrap(), 0, "peer sees a clean end");
    });
}
#[test]
fn only_the_given_ca_is_trusted() {
    within(15, "rejection", || {
        let (l, cfg, port) = listen();
        thread::spawn(move || unsafe { kryos_tls_accept(kryos_tcp_accept(l), cfg) });
        assert_eq!(connect(port, "other-ca.pem"), -1);
        assert_eq!(connect(port, "missing.pem"), -1);
    });
}
#[test]
fn tcp_close_wakes_a_blocked_reader() {
    within(15, "tcp close", || {
        let (l, _, port) = listen();
        let h = "127.0.0.1";
        let c = kryos_tcp_connect(h.as_ptr(), h.len(), port);
        let s = kryos_tcp_accept(l);
        let r = thread::spawn(move || { let mut b = [0u8; 8]; kryos_tcp_recv(c, b.as_mut_ptr(), 8) });
        thread::sleep(Duration::from_millis(200));
        kryos_socket_close(c); assert!(r.join().unwrap() <= 0);
        let mut b = [0u8; 8]; assert!(kryos_tcp_recv(s, b.as_mut_ptr(), 8) <= 0);
    });
}
