// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! UDP sockets with addresses as 16 bytes. Handles are never used twice.

use crate::net::{bound_socket, deadline_in, put_addr, sock_addr, wait_ready, Stop};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

struct Udp {
    s: UdpSocket,
    /// Bound to an IPv6 address: IPv4 destinations are sent in mapped form.
    v6: bool,
    closed: AtomicBool,
}

static NEXT: AtomicI64 = AtomicI64::new(9000);

fn table() -> std::sync::MutexGuard<'static, HashMap<i64, Arc<Udp>>> {
    static TABLE: OnceLock<Mutex<HashMap<i64, Arc<Udp>>>> = OnceLock::new();
    TABLE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

fn udp(fd: i64) -> Option<Arc<Udp>> {
    table().get(&fd).cloned()
}

/// WSAECONNRESET: an earlier datagram drew an ICMP "port unreachable". It says
/// nothing about this socket, which keeps working.
fn is_icmp_noise(e: &std::io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(10054)
}

/// `addr` 0: every address, both families. `port` 0: any. Handle or -1.
#[no_mangle]
pub unsafe extern "C" fn kryos_udp_open(addr: i64, port: i64) -> i64 {
    let made = bound_socket(addr, port, socket2::Type::DGRAM).and_then(|s| {
        // Room for bursts; the system may cap it.
        let _ = s.set_recv_buffer_size(1 << 20);
        let _ = s.set_send_buffer_size(1 << 20);
        s.set_nonblocking(true)?;
        Ok(UdpSocket::from(s))
    });
    let Ok(s) = made else { return -1 };
    let v6 = s.local_addr().is_ok_and(|a| a.is_ipv6());
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    table().insert(id, Arc::new(Udp { s, v6, closed: AtomicBool::new(false) }));
    id
}

/// One datagram (`len` 0 is allowed). Returns `len` or -1.
#[no_mangle]
pub unsafe extern "C" fn kryos_udp_send(fd: i64, addr: i64, port: i64, data: i64, len: i64) -> i64 {
    if !(0..=65535).contains(&len) || (len > 0 && data == 0) {
        return -1;
    }
    let (Some(u), Some(mut to)) = (udp(fd), sock_addr(addr, port)) else { return -1 };
    if let (true, IpAddr::V4(v4)) = (u.v6, to.ip()) {
        to = SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), to.port());
    }
    let data: &[u8] = if len == 0 { &[] } else { std::slice::from_raw_parts(data as *const u8, len as usize) };
    let deadline = deadline_in(10_000);
    loop {
        match u.s.send_to(data, to) {
            Ok(n) => return n as i64,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if wait_ready(&u.s, true, &u.closed, deadline).is_err() {
                    return -1;
                }
            }
            Err(e) if is_icmp_noise(&e) && deadline.is_some_and(|d| std::time::Instant::now() < d) => {}
            Err(_) => return -1,
        }
    }
}

/// n (0 is an empty datagram), -1 failed or closed, -2 time is up (`ms` 0: no
/// limit). `from` (may be 0) gets 16 bytes of address and the port as i64. A
/// datagram larger than `room` is dropped and gives -1 (Windows) or is cut.
#[no_mangle]
pub unsafe extern "C" fn kryos_udp_recv(fd: i64, buf: i64, room: i64, from: i64, ms: i64) -> i64 {
    if buf == 0 || room < 0 {
        return -1;
    }
    let Some(u) = udp(fd) else { return -1 };
    let slice = std::slice::from_raw_parts_mut(buf as *mut u8, room as usize);
    let deadline = deadline_in(ms);
    kryos_rt::executor::io_offload(|| loop {
        if u.closed.load(Ordering::Acquire) {
            return -1;
        }
        match u.s.recv_from(slice) {
            Ok((n, peer)) => {
                if from != 0 {
                    // A mapped sender on a dual-stack socket stays mapped.
                    put_addr(from, peer.ip());
                    ((from + 16) as *mut i64).write_unaligned(peer.port() as i64);
                }
                return n as i64;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => match wait_ready(&u.s, false, &u.closed, deadline) {
                Ok(()) => {}
                Err(Stop::TimedOut) => return -2,
                Err(Stop::Closed) => return -1,
            },
            Err(e) if is_icmp_noise(&e) => {
                if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                    return -2;
                }
            }
            Err(_) => return -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn kryos_udp_close(fd: i64) -> i64 {
    match table().remove(&fd) {
        Some(u) => {
            u.closed.store(true, Ordering::Release);
            0
        }
        None => -1,
    }
}
