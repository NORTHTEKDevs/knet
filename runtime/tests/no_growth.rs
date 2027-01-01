// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! Connections that are opened and closed must leave nothing on the heap.
#![cfg(feature = "tls")]
use kryos_stdlib_native::{net::*, tls::*};
mod certs;
use certs::fixture;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static BLOCKS: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, SeqCst);
        BLOCKS.fetch_add(1, SeqCst);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, SeqCst);
        BLOCKS.fetch_sub(1, SeqCst);
        System.dealloc(p, l)
    }
}
#[global_allocator]
static A: Counting = Counting;

fn listen() -> (i64, u16) {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let l = kryos_tcp_bind(b"127.0.0.1".as_ptr(), 9, port);
    assert!(l > 0);
    (l, port)
}

/// Live bytes gained per round after warm-up.
fn growth(warm: usize, rounds: usize, mut one: impl FnMut()) -> isize {
    for _ in 0..warm {
        one();
    }
    let (bytes, blocks) = (LIVE.load(SeqCst), BLOCKS.load(SeqCst));
    for _ in 0..rounds {
        one();
    }
    let per = (LIVE.load(SeqCst) - bytes) / rounds as isize;
    println!("{per} bytes, {} blocks over {rounds} rounds", BLOCKS.load(SeqCst) - blocks);
    per
}

// One test: the counters are for the whole process.
#[test]
fn closed_connections_leave_nothing_behind() {
    let (l, port) = listen();
    let tcp = growth(100, 1000, || {
        let c = kryos_tcp_connect(b"127.0.0.1".as_ptr(), 9, port);
        let s = kryos_tcp_accept(l);
        assert!(c > 0 && s > 0);
        kryos_socket_close(c);
        kryos_socket_close(s);
    });
    assert!(tcp < 8, "tcp: {tcp} bytes per connection");

    let (cert, key, ca) = (fixture("server.pem"), fixture("server.key"), fixture("ca.pem"));
    let cfg = unsafe { kryos_tls_server_config(cert.as_ptr(), cert.len(), key.as_ptr(), key.len()) };
    assert!(cfg > 0);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (stx, srx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            stx.send(unsafe { kryos_tls_accept(kryos_tcp_accept(l), cfg) }).unwrap();
        }
    });
    let tls = growth(400, 3000, || {
        tx.send(()).unwrap();
        let c = unsafe { kryos_tls_connect_ca(b"127.0.0.1".as_ptr(), 9, port, ca.as_ptr(), ca.len()) };
        let s = srx.recv().unwrap();
        assert!(c > 0 && s > 0, "{c} {s}");
        let mut b = [0u8; 8];
        unsafe {
            assert_eq!(kryos_tls_send(c, b"ping".as_ptr(), 4), 4);
            assert_eq!(kryos_tls_recv(s, b.as_mut_ptr(), 8), 4);
            kryos_tls_close(c);
            kryos_tls_close(s);
        }
    });
    assert!(tls < 40, "tls: {tls} bytes per connection");
}
