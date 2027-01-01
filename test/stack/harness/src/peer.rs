// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Stands in for the main program at the far end of the inner link. What it
// does is chosen by the destination port.
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const SECRET: [u8; 32] = [0x5a; 32];

#[derive(Default)]
pub struct Seen {
    pub conns: AtomicU64,
    pub open: AtomicU64,
    pub bad_hello: AtomicU64,
    pub taken: AtomicU64,   // bytes read from discard and slow connections
    pub given: AtomicU64,   // bytes written by source connections
    pub ends: AtomicU64,    // inner connections that reached end of input
    pub resets: AtomicU64,  // inner connections that broke
    pub hellos: Mutex<Vec<(u8, u16, [u8; 16], u16)>>,
    pub log: Mutex<Vec<String>>,
}

pub fn pat(i: u64) -> u8 {
    (i.wrapping_mul(31) ^ (i >> 8).wrapping_mul(7) ^ (i >> 17)) as u8
}

pub fn start() -> (u16, Arc<Seen>) {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    s.bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap().into()).unwrap();
    s.listen(-8192).unwrap(); // Windows: a negative number is a hint above 200
    let l: TcpListener = s.into();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let keep = seen.clone();
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { continue };
            let seen = keep.clone();
            thread::Builder::new()
                .stack_size(192 << 10)
                .spawn(move || {
                    seen.conns.fetch_add(1, SeqCst);
                    seen.open.fetch_add(1, SeqCst);
                    if serve(c, &seen).is_err() {
                        seen.resets.fetch_add(1, SeqCst);
                    }
                    seen.open.fetch_sub(1, SeqCst);
                })
                .unwrap();
        }
    });
    (port, seen)
}

fn drain(c: &mut TcpStream, seen: &Seen) -> std::io::Result<(u64, bool)> {
    let mut buf = vec![0u8; 65536];
    let mut n = 0u64;
    let mut good = true;
    loop {
        let r = c.read(&mut buf)?;
        if r == 0 {
            seen.ends.fetch_add(1, SeqCst);
            return Ok((n, good));
        }
        for (i, b) in buf[..r].iter().enumerate() {
            good &= *b == pat(n + i as u64);
        }
        n += r as u64;
        seen.taken.fetch_add(r as u64, SeqCst);
    }
}

fn serve(mut c: TcpStream, seen: &Seen) -> std::io::Result<()> {
    c.set_nodelay(true)?;
    let mut h = [0u8; 53];
    c.read_exact(&mut h)?;
    if h[..32] != SECRET {
        seen.bad_hello.fetch_add(1, SeqCst);
        return Ok(());
    }
    let kind = h[32];
    let program = u16::from_be_bytes([h[33], h[34]]);
    let addr: [u8; 16] = h[35..51].try_into().unwrap();
    let port = u16::from_be_bytes([h[51], h[52]]);
    seen.hellos.lock().unwrap().push((kind, program, addr, port));
    match port {
        81 | 86 => {
            c.write_all(&[1])?;
            drain(&mut c, seen)?;
            return Ok(());
        }
        82 => {
            c.write_all(&[4])?;
            drain(&mut c, seen)?;
            return Ok(());
        }
        83 => {
            let mut b = [0u8; 4096];
            while c.read(&mut b)? > 0 {}
            seen.ends.fetch_add(1, SeqCst);
            return Ok(());
        }
        _ => {}
    }
    c.write_all(&[0])?;
    if kind == 2 {
        return udp(c, seen);
    }
    if kind == 4 {
        return dns(c, seen);
    }
    match port {
        87 => {
            let mut b = [0u8; 10];
            c.read_exact(&mut b)?;
            socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO))?;
        }
        88 => {
            let mut b = [0u8; 2];
            c.read_exact(&mut b)?;
            c.write_all(b"bye")?;
            c.shutdown(Shutdown::Write)?;
            drain(&mut c, seen)?;
        }
        9 | 84 => {
            if port == 84 {
                thread::sleep(Duration::from_secs(10));
            }
            let (n, good) = drain(&mut c, seen)?;
            let mut r = n.to_be_bytes().to_vec();
            r.push(good as u8);
            c.write_all(&r)?;
            c.shutdown(Shutdown::Write)?;
        }
        19 => {
            let mut n = [0u8; 8];
            c.read_exact(&mut n)?;
            let n = u64::from_be_bytes(n);
            let mut buf = vec![0u8; 65536];
            let mut at = 0u64;
            while at < n {
                let k = (n - at).min(65536) as usize;
                for (i, b) in buf[..k].iter_mut().enumerate() {
                    *b = pat(at + i as u64);
                }
                c.write_all(&buf[..k])?;
                at += k as u64;
                seen.given.fetch_add(k as u64, SeqCst);
            }
            // Our half is done; the other may go on.
            c.shutdown(Shutdown::Write)?;
            let mut rest = Vec::new();
            c.read_to_end(&mut rest)?;
            seen.log.lock().unwrap().push(format!("after-eof:{}", String::from_utf8_lossy(&rest)));
            seen.ends.fetch_add(1, SeqCst);
        }
        _ => {
            let mut buf = vec![0u8; 16384];
            loop {
                let r = c.read(&mut buf)?;
                if r == 0 {
                    break;
                }
                c.write_all(&buf[..r])?;
            }
            seen.ends.fetch_add(1, SeqCst);
            c.shutdown(Shutdown::Write)?;
        }
    }
    Ok(())
}

// Frames: len(2) | addr(16) | port(2) | payload, sent straight back.
fn udp(mut c: TcpStream, seen: &Seen) -> std::io::Result<()> {
    let mut head = [0u8; 20];
    loop {
        if c.read_exact(&mut head).is_err() {
            seen.ends.fetch_add(1, SeqCst);
            return Ok(());
        }
        let n = u16::from_be_bytes([head[0], head[1]]) as usize;
        let mut body = vec![0u8; n];
        c.read_exact(&mut body)?;
        // "big:<n>" asks for a reply of n bytes.
        if let Some(rest) = body.strip_prefix(b"big:") {
            let k: usize = std::str::from_utf8(rest).unwrap().parse().unwrap();
            body = (0..k).map(|i| pat(i as u64)).collect();
            head[0..2].copy_from_slice(&(k as u16).to_be_bytes());
        }
        let mut out = head.to_vec();
        out.extend_from_slice(&body);
        c.write_all(&out)?;
    }
}

fn dns(mut c: TcpStream, seen: &Seen) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    loop {
        if c.read_exact(&mut head).is_err() {
            seen.ends.fetch_add(1, SeqCst);
            return Ok(());
        }
        let n = u16::from_be_bytes(head) as usize;
        let mut msg = vec![0u8; n];
        c.read_exact(&mut msg)?;
        msg.extend_from_slice(b"+answer");
        let mut out = (msg.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        c.write_all(&out)?;
    }
}
