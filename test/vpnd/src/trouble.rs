// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! Trouble on the way between a client and this server, for each direction by itself. It acts
//! on the packets of the VPN as they travel outside, encrypted.
//!
//! Over UDP every kind means what it says. Over TCP the system's own TCP has already put
//! everything in order, so there a lost packet is one that comes late, together with all that
//! is behind it, as after a retransmission; duplicates and reordering do not exist; silence
//! holds everything back until it ends. When more waits than may wait, nobody reads from the
//! connection or writes to it any more, as with full buffers.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::outer::Via;
use crate::util::{Dice, lock};
use crate::win::{self, Alarm};

/// How many packets may wait on the way; what comes beyond that is dropped.
const MOST: usize = 200_000;
/// How many packets of a stream are held back while it is silent, before it is full.
const HELD: usize = 200;

/// What goes wrong in one direction. All zero: nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Trouble {
    /// Milliseconds every packet takes longer.
    pub delay: f64,
    /// Up to so many milliseconds more or less, at random; the order stays, so a packet may
    /// have to wait for a late one before it.
    pub jitter: f64,
    /// The share of packets that are lost, from 0 to 1.
    pub loss: f64,
    /// The chance of each packet to be the first of a burst of loss, and how long bursts are.
    pub burst: f64,
    pub burst_len: u64,
    /// The share of packets that arrive later than those behind them, and how much later.
    pub reorder: f64,
    pub reorder_ms: f64,
    /// The share of packets that arrive twice.
    pub dup: f64,
    /// The share of packets with one bit turned over.
    pub corrupt: f64,
    /// Megabits a second, and how many milliseconds of packets may wait for their turn.
    pub rate: f64,
    pub queue: f64,
    /// Packets that are larger than this, with their IP header, are lost.
    pub mtu: u64,
    /// Nothing arrives.
    pub silent: bool,
    pub seed: u64,
}

const NUMBERS: [&str; 14] = ["delay", "jitter", "loss", "burst", "burst_len", "reorder", "reorder_ms", "dup", "corrupt", "rate", "queue", "mtu", "seed", "silent"];

impl Trouble {
    /// Takes what `args` names; what it does not name stays as it is in `self`.
    pub fn with(mut self, args: &Value) -> Result<Trouble, String> {
        let map = args.as_object().ok_or("trouble needs names and numbers")?;
        for (name, value) in map {
            if matches!(name.as_str(), "do" | "id" | "dir" | "add") {
                continue;
            }
            if !NUMBERS.contains(&name.as_str()) {
                return Err(format!("no such trouble: {name}; there are {}", NUMBERS.join(", ")));
            }
            let number = match value {
                Value::Bool(on) => f64::from(u8::from(*on)),
                Value::Number(number) => number.as_f64().unwrap_or(-1.0),
                _ => return Err(format!("{name} needs a number")),
            };
            let share = matches!(name.as_str(), "loss" | "burst" | "reorder" | "dup" | "corrupt");
            if !(0.0..=if share { 1.0 } else { 1e9 }).contains(&number) {
                return Err(format!("{name} is {}", if share { "a share from 0 to 1" } else { "a number from 0 on" }));
            }
            match name.as_str() {
                "delay" => self.delay = number,
                "jitter" => self.jitter = number,
                "loss" => self.loss = number,
                "burst" => self.burst = number,
                "burst_len" => self.burst_len = number as u64,
                "reorder" => self.reorder = number,
                "reorder_ms" => self.reorder_ms = number,
                "dup" => self.dup = number,
                "corrupt" => self.corrupt = number,
                "rate" => self.rate = number,
                "queue" => self.queue = number,
                "mtu" => self.mtu = number as u64,
                "seed" => self.seed = number as u64,
                _ => self.silent = number != 0.0,
            }
        }
        Ok(self)
    }

    fn is_none(&self) -> bool {
        Trouble { seed: 0, burst_len: 0, reorder_ms: 0.0, queue: 0.0, ..self.clone() } == Trouble::default()
    }

    /// How many milliseconds of packets may wait for the line.
    fn line(&self) -> f64 {
        if self.queue > 0.0 { self.queue } else { 100.0 }
    }

    pub fn json(&self) -> Value {
        let mut out = serde_json::Map::new();
        for (name, value) in [
            ("delay", self.delay),
            ("jitter", self.jitter),
            ("loss", self.loss),
            ("burst", self.burst),
            ("burst_len", self.burst_len as f64),
            ("reorder", self.reorder),
            ("reorder_ms", self.reorder_ms),
            ("dup", self.dup),
            ("corrupt", self.corrupt),
            ("rate", self.rate),
            ("queue", self.queue),
            ("mtu", self.mtu as f64),
        ] {
            if value != 0.0 {
                out.insert(name.into(), json!(value));
            }
        }
        if self.silent {
            out.insert("silent".into(), json!(true));
        }
        Value::Object(out)
    }
}

#[derive(Default)]
struct Counts {
    packets: AtomicU64,
    bytes: AtomicU64,
    largest: AtomicU64,
    lost: AtomicU64,
    queue_full: AtomicU64,
    too_big: AtomicU64,
    silenced: AtomicU64,
    doubled: AtomicU64,
    reordered: AtomicU64,
    corrupted: AtomicU64,
}

struct Waiting {
    due: Instant,
    number: u64,
    via: Via,
    data: Vec<u8>,
}

impl PartialEq for Waiting {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}
impl Eq for Waiting {}
impl PartialOrd for Waiting {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Waiting {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.due, self.number).cmp(&(other.due, other.number))
    }
}

struct State {
    trouble: Trouble,
    dice: Dice,
    waiting: BinaryHeap<Reverse<Waiting>>,
    /// What a stream has sent while it was silent.
    held: Vec<(Via, Vec<u8>)>,
    number: u64,
    /// How many packets of the present burst are still to be lost.
    burst_left: u64,
    /// When the line is free again, for a limited rate.
    free: Instant,
    /// When the last packet in order arrives.
    last: Instant,
    /// Set while packets that have waited are being delivered: nothing may overtake them.
    busy: bool,
}

type Deliver = Box<dyn Fn(Vec<(Via, Vec<u8>)>) + Send + Sync>;

pub struct Link {
    pub name: &'static str,
    /// Set while packets go straight through.
    clear: AtomicBool,
    state: Mutex<State>,
    counts: Counts,
    alarm: Arc<Alarm>,
    deliver: OnceLock<Deliver>,
}

impl Link {
    pub fn new(name: &'static str) -> Arc<Link> {
        let now = Instant::now();
        Arc::new(Link {
            name,
            clear: AtomicBool::new(true),
            state: Mutex::new(State {
                trouble: Trouble::default(),
                dice: Dice::new(1),
                waiting: BinaryHeap::new(),
                held: Vec::new(),
                number: 0,
                burst_left: 0,
                free: now,
                last: now,
                busy: false,
            }),
            counts: Counts::default(),
            alarm: Alarm::new(),
            deliver: OnceLock::new(),
        })
    }

    /// Says where packets go that have waited, and starts the thread that takes them there.
    pub fn start(self: &Arc<Link>, deliver: Deliver) {
        assert!(self.deliver.set(deliver).is_ok(), "a link is started once");
        let link = self.clone();
        std::thread::Builder::new().name(format!("link {}", self.name)).spawn(move || link.run()).expect("a thread");
    }

    pub fn trouble(&self) -> Trouble {
        lock(&self.state).trouble.clone()
    }

    pub fn set(&self, trouble: Trouble) {
        let mut state = lock(&self.state);
        if trouble.seed != state.trouble.seed || state.trouble.is_none() {
            state.dice = Dice::new(trouble.seed.max(1));
        }
        state.burst_left = 0;
        let now = Instant::now();
        state.free = now;
        let ends = state.trouble.silent && !trouble.silent;
        state.trouble = trouble;
        if ends {
            // What streams have sent meanwhile arrives now, as after a cable was put back.
            for (via, data) in std::mem::take(&mut state.held) {
                let number = state.number;
                state.number += 1;
                let due = now.max(state.last);
                state.waiting.push(Reverse(Waiting { due, number, via, data }));
            }
        }
        self.settle(&state);
        drop(state);
        self.alarm.ring();
    }

    fn settle(&self, state: &State) {
        self.clear.store(state.trouble.is_none() && state.waiting.is_empty() && state.held.is_empty() && !state.busy, Ordering::SeqCst);
    }

    /// Whether the packet goes on at once, as it is. If not, it is lost, or the link has taken
    /// it and brings it later.
    pub fn pass(&self, via: &Via, data: &[u8]) -> bool {
        self.counts.packets.fetch_add(1, Ordering::Relaxed);
        self.counts.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        self.counts.largest.fetch_max(data.len() as u64, Ordering::Relaxed);
        if self.clear.load(Ordering::Relaxed) {
            return true;
        }
        self.troubled(via, data)
    }

    /// Whether so much of a stream waits that its buffers would be full.
    pub fn full(&self) -> bool {
        if self.clear.load(Ordering::Relaxed) {
            return false;
        }
        let state = lock(&self.state);
        let line = state.free.saturating_duration_since(Instant::now());
        state.held.len() >= HELD || state.trouble.rate > 0.0 && line.as_secs_f64() * 1000.0 > state.trouble.line()
    }

    fn troubled(&self, via: &Via, data: &[u8]) -> bool {
        let now = Instant::now();
        let stream = via.is_stream();
        let add = |counter: &AtomicU64| {
            counter.fetch_add(1, Ordering::Relaxed);
        };
        let mut guard = lock(&self.state);
        let state = &mut *guard;
        let t = state.trouble.clone();
        if t.silent {
            add(&self.counts.silenced);
            if stream && state.held.len() < MOST {
                state.held.push((via.clone(), data.to_vec()));
            }
            return false;
        }
        if t.mtu > 0 && !stream && data.len() as u64 + 28 > t.mtu {
            add(&self.counts.too_big);
            return false;
        }
        let mut lost = false;
        if state.burst_left > 0 {
            state.burst_left -= 1;
            lost = true;
        } else if state.dice.hits(t.burst) {
            state.burst_left = t.burst_len.max(1) - 1;
            lost = true;
        }
        lost |= state.dice.hits(t.loss);
        if lost {
            add(&self.counts.lost);
            if !stream {
                return false;
            }
        }
        // The line: one packet after the other, and only so many may wait for it.
        let mut leaves = now;
        if t.rate > 0.0 {
            let starts = now.max(state.free);
            if !stream && (starts - now).as_secs_f64() * 1000.0 > t.line() {
                add(&self.counts.queue_full);
                return false;
            }
            leaves = starts + Duration::from_secs_f64(data.len() as f64 * 8.0 / (t.rate * 1e6));
            state.free = leaves;
        }
        let mut wait = t.delay;
        if t.jitter > 0.0 {
            wait += (state.dice.unit() * 2.0 - 1.0) * t.jitter;
        }
        if lost {
            // A stream repairs the loss after about one more round trip.
            wait += (2.0 * t.delay).max(200.0);
        }
        let mut due = leaves + Duration::from_secs_f64(wait.max(0.0) / 1000.0);
        let back = !stream && state.dice.hits(t.reorder);
        due = due.max(state.last);
        if back {
            add(&self.counts.reordered);
            due += Duration::from_secs_f64(if t.reorder_ms > 0.0 { t.reorder_ms } else { 5.0 } / 1000.0);
        } else {
            state.last = due;
        }
        let twice = !stream && state.dice.hits(t.dup);
        let broken = !data.is_empty() && state.dice.hits(t.corrupt);
        if due <= now && state.waiting.is_empty() && !state.busy && !twice && !broken {
            return true;
        }
        if state.waiting.len() >= MOST {
            add(&self.counts.queue_full);
            return false;
        }
        let first = state.waiting.peek().is_none_or(|Reverse(first)| due < first.due);
        let mut packet = data.to_vec();
        if twice {
            add(&self.counts.doubled);
            state.waiting.push(Reverse(Waiting { due, number: state.number, via: via.clone(), data: packet.clone() }));
            state.number += 1;
        }
        if broken {
            add(&self.counts.corrupted);
            let bit = state.dice.next() as usize % (packet.len() * 8);
            packet[bit / 8] ^= 1 << (bit % 8);
        }
        state.waiting.push(Reverse(Waiting { due, number: state.number, via: via.clone(), data: packet }));
        state.number += 1;
        drop(guard);
        if first {
            self.alarm.ring();
        }
        false
    }

    fn run(&self) {
        // It sleeps nearly always, and what it does has to be done in time.
        win::on_time();
        let deliver = self.deliver.get().expect("set before the thread");
        loop {
            let mut ready = Vec::new();
            let wait;
            {
                let mut state = lock(&self.state);
                let now = Instant::now();
                while ready.len() < 256 && state.waiting.peek().is_some_and(|Reverse(first)| first.due <= now) {
                    let Reverse(first) = state.waiting.pop().expect("looked at just now");
                    ready.push((first.via, first.data));
                }
                wait = state.waiting.peek().map_or(Duration::from_secs(3600), |Reverse(first)| first.due.saturating_duration_since(now));
                state.busy = !ready.is_empty();
                self.settle(&state);
            }
            if ready.is_empty() {
                self.alarm.wait(wait);
            } else {
                deliver(ready);
            }
        }
    }

    pub fn facts(&self) -> Value {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let (trouble, waiting) = {
            let state = lock(&self.state);
            (state.trouble.json(), state.waiting.len() + state.held.len())
        };
        json!({
            "trouble": trouble,
            "packets": get(&self.counts.packets),
            "bytes": get(&self.counts.bytes),
            "largest": get(&self.counts.largest),
            "lost": get(&self.counts.lost),
            "queue_full": get(&self.counts.queue_full),
            "too_big": get(&self.counts.too_big),
            "silenced": get(&self.counts.silenced),
            "doubled": get(&self.counts.doubled),
            "reordered": get(&self.counts.reordered),
            "corrupted": get(&self.counts.corrupted),
            "waiting": waiting,
        })
    }
}
