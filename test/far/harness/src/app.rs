// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// What the programs on both ends do with a connection, and the caller of far.kry.
use crate::far::{Addr, Far};
use crate::net::Rng;
use crate::rt::mem;

// Bytes that say where they belong: a prime number of random ones in turn.
const PRIME: usize = 65521;
pub fn text() -> &'static [u8] {
    static T: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    T.get_or_init(|| { let mut r = Rng(77); (0..PRIME).map(|_| r.u() as u8).collect() })
}
fn begin(stream: u64, at: u64) -> usize { ((at + stream * 7919) % PRIME as u64) as usize }
pub fn fill(stream: u64, at: u64, b: &mut [u8]) {
    let (mut i, mut o) = (0, begin(stream, at));
    while i < b.len() {
        let k = (b.len() - i).min(PRIME - o);
        b[i..i + k].copy_from_slice(&text()[o..o + k]);
        i += k;
        o = 0;
    }
}
pub fn check(stream: u64, at: u64, b: &[u8]) -> Result<(), String> {
    let (mut i, mut o) = (0, begin(stream, at));
    while i < b.len() {
        let k = (b.len() - i).min(PRIME - o);
        if b[i..i + k] != text()[o..o + k] {
            let j = (0..k).find(|j| b[i + j] != text()[o + j]).unwrap();
            return Err(format!("wrong byte at {} (piece at {at}, {} bytes)", at + (i + j) as u64, b.len()));
        }
        i += k;
        o = 0;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    Sent,     // our end follows our last byte
    Theirs,   // only after theirs
    Break(u64), // cut off after so many bytes received
    Drop(u64),  // closes without an end after so many bytes sent (what was put must still arrive)
}

// One connection as both programs see it. `up` is from the side that opens.
#[derive(Clone, Debug)]
pub struct Script {
    pub id: u64,
    pub start: u64, // us
    pub up: u64,
    pub down: u64,
    pub up_after: u64,   // sends after it has received so many
    pub down_after: u64,
    pub end_a: End,
    pub end_b: End,
    pub speed_a: u64, // bytes per ms a program reads, 0: all at once
    pub speed_b: u64,
    pub hold: u64,    // ms at most that a place is kept while Windows works on it
    pub pause: u64,   // us between the pieces a program sends
    pub piece: u64,
}
impl Script {
    pub fn plain(id: u64, up: u64, down: u64) -> Script {
        Script { id, start: 0, up, down, up_after: 0, down_after: up.min(1 << 14), end_a: End::Sent, end_b: End::Sent, speed_a: 0, speed_b: 0, hold: 0, pause: 0, piece: u64::MAX }
    }
}

// A program on top of far.kry, on either end.
pub struct App {
    pub c: i64,
    pub s: Script,
    pub b: bool, // the side that answers
    pub sent: u64,
    pub got: u64,
    pub finished: bool,
    pub closed: bool,
    pub state: i64,
    pub why: i64,
    pub opened_at: u64,
    pub first_at: u64,
    pub last_at: u64, // last time bytes came
    pub ended_at: u64,
    pub longest: u64, // longest time between two arrivals
    out: Option<(i64, usize, u64)>,
    inn: Option<(i64, usize, u64)>,
    next_read: u64,
    next_send: u64,
    pub named: bool,
    pub taking: bool,
}

impl App {
    pub fn new(c: i64, s: Script, b: bool) -> App {
        App { c, s, b, sent: 0, got: 0, finished: false, closed: false, state: 1, why: 0, opened_at: 0, first_at: 0, last_at: 0, ended_at: 0, longest: 0, out: None, inn: None, next_read: 0, next_send: 0, named: true, taking: false }
    }
    pub fn to_send(&self) -> u64 { if self.b { self.s.down } else { self.s.up } }
    pub fn to_get(&self) -> u64 { if self.b { self.s.up } else { self.s.down } }
    fn after(&self) -> u64 { if self.b { self.s.down_after } else { self.s.up_after } }
    fn end(&self) -> End { if self.b { self.s.end_b } else { self.s.end_a } }
    pub fn their_end(&self) -> End { if self.b { self.s.end_a } else { self.s.end_b } }
    fn speed(&self) -> u64 { if self.b { self.s.speed_b } else { self.s.speed_a } }
    fn stream_out(&self) -> u64 { self.s.id * 2 + self.b as u64 }
    fn stream_in(&self) -> u64 { self.s.id * 2 + !self.b as u64 }

    // Does what can be done now; says when it wants to go on by itself.
    pub fn step(&mut self, f: &Far, t: u64, now: i64, r: &mut Rng) -> Result<u64, String> {
        if self.closed { return Ok(u64::MAX) }
        self.named = false;
        let mut again = u64::MAX;
        let id = self.s.id;
        let was = self.state;
        self.state = f.state(self.c);
        if self.state != was && self.state >= 2 && was == 1 && self.state != 5 { self.opened_at = t }
        if self.state < was { return Err(format!("connection {id}: state {was} became {}", self.state)) }
        if self.state == 5 { self.why = f.why(self.c); if !(1..=5).contains(&self.why) { return Err(format!("connection {id}: broken, why {}", self.why)) } }

        // receiving
        loop {
            if let Some((p, n, until)) = self.inn {
                if until > t { again = again.min(until); break }
                mem().range(p, n, "read");
                let b = unsafe { std::slice::from_raw_parts(p as *const u8, n) };
                if self.got + n as u64 > self.to_get() { return Err(format!("connection {id}: more bytes than were sent, {} of {}", self.got + n as u64, self.to_get())) }
                check(self.stream_in(), self.got, b).map_err(|e| format!("connection {id} {}: {e}", if self.b { "up" } else { "down" }))?;
                let mut k = n;
                if self.s.hold > 0 && r.chance(0.3) { k = r.below(n as u64 + 1) as usize }
                if self.speed() > 0 {
                    k = k.min((self.speed() * 10) as usize);
                    self.next_read = t + k as u64 * 1000 / self.speed();
                }
                f.take(self.c, k, now);
                self.got += k as u64;
                self.inn = None;
                if self.first_at == 0 { self.first_at = t; self.last_at = t }
                self.longest = self.longest.max(t - self.last_at);
                self.last_at = t;
                continue;
            }
            if self.next_read > t { again = again.min(self.next_read); break }
            let Some((p, n)) = f.ready(self.c) else { break };
            self.inn = Some((p, n, if self.s.hold > 0 { t + r.below(self.s.hold * 1000) } else { t }));
        }
        if let End::Break(k) = self.end() { if self.got >= k { self.shut(f, now); return Ok(u64::MAX) } }
        self.state = f.state(self.c);
        // sending
        loop {
            if self.finished || self.state == 5 { break }
            if let Some((p, n, until)) = self.out {
                if until > t { again = again.min(until); break }
                // Windows wrote into it all the while: the place must still be ours
                mem().range(p, n, "write");
                let k = (n as u64).min(self.to_send() - self.sent).min(self.s.piece) as usize;
                let k = if self.s.hold > 0 && r.chance(0.1) { 0 } else if self.s.hold > 0 && r.chance(0.3) { r.range(1, k as u64) as usize } else { k };
                fill(self.stream_out(), self.sent, unsafe { std::slice::from_raw_parts_mut(p as *mut u8, k) });
                f.put(self.c, k, now);
                self.sent += k as u64;
                self.out = None;
                if self.s.pause > 0 { self.next_send = t + self.s.pause }
                if let End::Drop(k) = self.end() { if self.sent >= k { self.shut(f, now); return Ok(u64::MAX) } }
                continue;
            }
            if self.sent == self.to_send() {
                if self.end() == End::Sent || (self.end() == End::Theirs && self.state >= 3) || matches!(self.end(), End::Drop(_)) {
                    if matches!(self.end(), End::Drop(_)) { self.shut(f, now); return Ok(u64::MAX) }
                    f.finish(self.c, now);
                    self.finished = true;
                }
                break;
            }
            if self.got < self.after() { break }
            if self.next_send > t { again = again.min(self.next_send); break }
            let Some((p, n)) = f.room(self.c) else { break };
            self.out = Some((p, n, if self.s.hold > 0 { t + r.below(self.s.hold * 1000) } else { t }));
        }
        // the state may have moved on through our own calls
        self.state = f.state(self.c);
        if self.state == 4 && self.inn.is_none() && self.out.is_none() {
            if self.got != self.to_get() && !matches!(self.their_end(), End::Drop(_)) { return Err(format!("connection {id}: ended after {} of {} bytes", self.got, self.to_get())) }
            self.ended_at = t;
            self.shut(f, now);
            return Ok(u64::MAX);
        }
        // what came before it broke can still be read
        if self.state == 5 && self.inn.is_none() && (self.next_read <= t || f.ready(self.c).is_none()) {
            if self.why == 0 { self.why = f.why(self.c) }
            self.ended_at = t;
            self.shut(f, now);
            return Ok(u64::MAX);
        }
        Ok(again)
    }
    // The places end with the close; what is said about them later counts for nothing.
    fn shut(&mut self, f: &Far, now: i64) {
        self.closed = true;
        let late = self.s.hold > 0 && self.s.id & 1 == 1;
        if late { f.close(self.c, now) }
        if let Some((p, n, _)) = self.out.take() { if !late { mem().range(p, n, "write") } f.put(self.c, 0, now) }
        if let Some((p, n, _)) = self.inn.take() { if !late { mem().range(p, n, "read") } f.take(self.c, 0, now) }
        if !late { f.close(self.c, now) }
        f.take(self.c, 100, now);
        f.put(self.c, 100, now);
        assert!(f.room(self.c).is_none() && f.ready(self.c).is_none() && f.state(self.c) == 5);
    }
}

// The caller of far.kry: one loop that gives it packets and time.
pub struct Caller {
    pub f: Far,
    pub apps: Vec<App>,
    pub by_c: std::collections::HashMap<i64, usize>,
    pub wake: u64,
    pub base: i64,
    pub lag: u64, // us that a timer may be late
    pub waits: Vec<u64>,
    pub talk: bool,
    pub name: &'static str,
    last: String,
}

impl Caller {
    pub fn new(f: Far, base: i64, lag: u64) -> Caller { Caller { f, apps: vec![], by_c: Default::default(), wake: 0, base, lag, waits: vec![], talk: false, name: "", last: String::new() } }
    pub fn now(&self, t: u64) -> i64 { self.base + (t / 1000) as i64 }
    pub fn open(&mut self, a: &Addr, port: u16, s: Script, b: bool, t: u64) -> Result<(), String> {
        let c = self.f.tcp(a, port, self.now(t));
        if c <= 0 { return Err(format!("far_tcp gave {c}")) }
        self.by_c.insert(c, self.apps.len());
        self.apps.push(App::new(c, s, b));
        self.waits.push(0);
        Ok(())
    }
    // As if it had never been.
    pub fn forget(&mut self, i: usize, now: i64) {
        let mut a = self.apps.remove(i);
        self.waits.remove(i);
        self.by_c.remove(&a.c);
        for k in self.by_c.values_mut() { if *k > i { *k -= 1 } }
        if !a.closed { a.shut(&self.f, now) }
    }
    // Everything that can happen now. The packets go to `out`.
    pub fn run(&mut self, t: u64, r: &mut Rng, out: &mut Vec<Vec<u8>>) -> Result<(), String> {
        let now = self.now(t);
        let mut rounds = 0;
        loop {
            loop {
                let c = self.f.changed();
                if c == 0 { break }
                if self.talk { println!("{:>12.3} {} changed {c}: state {}", t as f64 / 1000.0, self.name, self.f.state(c)) }
                if let Some(i) = self.by_c.get(&c) { self.apps[*i].named = true; }
            }
            let mut some = false;
            for i in 0..self.apps.len() {
                if self.apps[i].closed { continue }
                if self.apps[i].named || self.waits[i] <= t {
                    some = true;
                    self.waits[i] = self.apps[i].step(&self.f, t, now, r)?;
                    if self.apps[i].closed { self.by_c.remove(&self.apps[i].c); }
                }
            }
            let mut any = false;
            while let Some(p) = self.f.output(now) { out.push(p); any = true }
            rounds += 1;
            if !some && !any { break }
            if rounds > 100_000 { return Err("the caller goes round and round".into()) }
        }
        if self.talk && t / 1000 >= crate::LIST.load(std::sync::atomic::Ordering::Relaxed) { for a in &self.apps { if !a.closed && (self.apps.len() < 4 || a.s.id + 1000 == crate::ONLY.load(std::sync::atomic::Ordering::Relaxed) as u64) { println!("{:>12.3} {} {}", t as f64 / 1000.0, self.name, self.f.list(a.c)) } } }
        if self.talk { for a in &self.apps { if !a.closed && self.apps.len() < 4 { let l = self.f.show(a.c); if l != self.last { println!("{:>12.3} {} {l}", t as f64 / 1000.0, self.name); self.last = l } } } }
        let due = self.f.due(now);
        if due == 0 { return Err("far_output gave nothing, far_due says at once".into()) }
        self.wake = (t / 1000 + due as u64) * 1000 + r.below(self.lag + 1);
        for (i, w) in self.waits.iter().enumerate() { if !self.apps[i].closed { self.wake = self.wake.min(*w) } }
        Ok(())
    }
}
