// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The other end as smoltcp, a TCP by other people.
use crate::app::{check, fill, End, Script};
use crate::far::Addr;
use crate::net::Rng;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::VecDeque;

pub struct Pipe { pub inn: VecDeque<Vec<u8>>, pub out: Vec<Vec<u8>>, pub mtu: usize }
pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut Vec<Vec<u8>>);
impl RxToken for Rx { fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R { f(&self.0) } }
impl<'a> TxToken for Tx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, n: usize, f: F) -> R {
        let mut b = vec![0; n];
        let r = f(&mut b);
        self.0.push(b);
        r
    }
}
impl Device for Pipe {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> { self.inn.pop_front().map(|p| (Rx(p), Tx(&mut self.out))) }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> { Some(Tx(&mut self.out)) }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

pub struct SmolApp {
    pub s: Script, pub h: SocketHandle, pub sent: u64, pub got: u64, pub closed: bool, pub done: bool, pub reset: bool, pub opened: bool,
    next_read: u64, next_send: u64, pub last_at: u64, pub longest: u64, pub first_at: u64,
}

pub struct Smol { pub iface: Interface, pub sockets: SocketSet<'static>, pub dev: Pipe, pub apps: Vec<SmolApp>, pub wake: u64 }

pub fn ip(a: &Addr) -> IpAddress {
    if a[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255] { IpAddress::v4(a[12], a[13], a[14], a[15]) }
    else { IpAddress::Ipv6(std::net::Ipv6Addr::from(*a)) }
}

impl Smol {
    pub fn new(a4: Addr, a6: Addr, mtu: usize, seed: u64) -> Smol {
        let mut dev = Pipe { inn: VecDeque::new(), out: vec![], mtu };
        let mut c = Config::new(HardwareAddress::Ip);
        c.random_seed = seed;
        let mut iface = Interface::new(c, &mut dev, Instant::from_micros(0));
        iface.update_ip_addrs(|v| {
            v.push(IpCidr::new(ip(&a4), 0)).unwrap();
            v.push(IpCidr::new(ip(&a6), 0)).unwrap();
        });
        Smol { iface, sockets: SocketSet::new(vec![]), dev, apps: vec![], wake: u64::MAX }
    }
    pub fn listen(&mut self, port: u16, s: Script, rx: usize, tx: usize, delay: Option<u64>) {
        let mut k = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; rx]), tcp::SocketBuffer::new(vec![0; tx]));
        k.set_nagle_enabled(false);
        k.set_ack_delay(delay.map(Duration::from_millis));
        k.set_congestion_control(tcp::CongestionControl::Cubic);
        k.listen(port).unwrap();
        let h = self.sockets.add(k);
        self.apps.push(SmolApp { s, h, sent: 0, got: 0, closed: false, done: false, reset: false, opened: false, next_read: 0, next_send: 0, last_at: 0, longest: 0, first_at: 0 });
    }
    // The first call is forgotten, the next one counts.
    pub fn listen_again(&mut self, i: usize, port: u16, s: Script, rx: usize, tx: usize, delay: Option<u64>) {
        self.sockets.get_mut::<tcp::Socket>(self.apps[i].h).abort();
        self.listen(port, s, rx, tx, delay);
        let new = self.apps.pop().unwrap();
        self.apps[i] = new;
    }
    pub fn run(&mut self, t: u64, r: &mut Rng, out: &mut Vec<Vec<u8>>) -> Result<(), String> {
        let ts = Instant::from_micros(t as i64);
        let mut again = u64::MAX;
        for _ in 0..1000 {
            let changed = self.iface.poll(ts, &mut self.dev, &mut self.sockets);
            let mut some = false;
            for a in &mut self.apps {
                if a.done { continue }
                let k = self.sockets.get_mut::<tcp::Socket>(a.h);
                let id = a.s.id;
                if !a.opened { if k.may_send() || k.may_recv() { a.opened = true } else { continue } }
                // receiving
                while k.can_recv() {
                    if a.next_read > t { again = again.min(a.next_read); break }
                    let most = if a.s.speed_b > 0 { (a.s.speed_b * 10) as usize } else { usize::MAX };
                    let (n, e) = k.recv(|b| {
                        let n = b.len().min(most);
                        (n, (n, if a.got + n as u64 > a.s.up { Err(format!("{} of {}", a.got + n as u64, a.s.up)) } else { check(id * 2, a.got, &b[..n]) }))
                    }).map_err(|e| format!("smoltcp recv {e:?}"))?;
                    e.map_err(|e| format!("connection {id} up: {e}"))?;
                    a.got += n as u64;
                    if a.s.speed_b > 0 { a.next_read = t + n as u64 * 1000 / a.s.speed_b }
                    if a.first_at == 0 { a.first_at = t; a.last_at = t }
                    a.longest = a.longest.max(t - a.last_at);
                    a.last_at = t;
                    some = true;
                }
                if let End::Break(n) = a.s.end_b { if a.got >= n { k.abort(); a.done = true; a.reset = true; continue } }
                // sending
                while !a.closed && k.can_send() && a.sent < a.s.down && a.got >= a.s.down_after {
                    if a.next_send > t { again = again.min(a.next_send); break }
                    let left = (a.s.down - a.sent).min(a.s.piece) as usize;
                    let n = k.send(|b| { let n = b.len().min(left); fill(id * 2 + 1, a.sent, &mut b[..n]); (n, n) }).map_err(|e| format!("smoltcp send {e:?}"))?;
                    a.sent += n as u64;
                    if a.s.pause > 0 { a.next_send = t + a.s.pause }
                    some = true;
                    if let End::Drop(n) = a.s.end_b { if a.sent >= n { break } }
                }
                let theirs = !k.may_recv();
                if let End::Drop(n) = a.s.end_b { if a.sent >= n.min(a.s.down) && !a.closed { k.close(); a.closed = true; some = true } }
                if !a.closed && a.sent == a.s.down && (a.s.end_b == End::Sent || (a.s.end_b == End::Theirs && theirs) || (matches!(a.s.end_b, End::Break(_)) && theirs)) {
                    k.close();
                    a.closed = true;
                    some = true;
                }
                if (!k.is_active() || k.state() == tcp::State::TimeWait) && !k.can_recv() { a.done = true; }
            }
            if !changed_any(&changed) && !some { break }
        }
        out.append(&mut self.dev.out);
        self.wake = again.min(match self.iface.poll_delay(ts, &self.sockets) { Some(d) => t + d.total_micros().max(1), None => u64::MAX });
        let _ = r;
        Ok(())
    }
}
fn changed_any(r: &smoltcp::iface::PollResult) -> bool { *r == smoltcp::iface::PollResult::SocketStateChanged }
