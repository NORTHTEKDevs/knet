// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// How fast is one connection over different ways, compared with what CUBIC can
// reach there (RFC 9438, 5.2) and with the line itself.
use crate::app::Script;
use crate::net::Way;
use crate::sim::{Plan, World};

pub struct Row { pub rtt: u64, pub loss: f64, pub rate: u64, pub up: bool, pub smol: bool, pub mbit: f64, pub may: f64, pub line: f64, pub again: i64, pub timeouts: i64, pub stall: u64, pub note: String }

impl Row {
    // What has to be reached: most of the line without losses (less where the start
    // alone takes many seconds). With one packet lost in a thousand for no reason still a
    // good part of it, and with more of them more than CUBIC by itself would reach.
    // And nobody waits longer than it takes to send something three times.
    pub fn least(&self) -> f64 {
        let share = |a, b, c, d| match self.rtt { 0..=200 => a, 201..=400 => b, 401..=800 => c, _ => d };
        if self.loss == 0.0 { self.line * share(0.85, 0.75, 0.55, 0.35) }
        else if self.loss <= 0.001 { self.line * share(0.6, 0.4, 0.2, 0.1) }
        else { self.may * 1.2 }
    }
    pub fn longest(&self) -> u64 { self.rtt * 3 + 1000 }
    pub fn bad(&self) -> Option<String> {
        if self.mbit < self.least() { return Some(format!("less than {:.1} Mbit/s", self.least())) }
        if self.stall > self.longest() { return Some(format!("nothing came for {} ms", self.stall)) }
        None
    }
}

// Segments in the air on average.
fn cubic(rtt: f64, p: f64) -> f64 {
    if p <= 0.0 { return f64::MAX }
    let w = 1.054 * (rtt.powi(3) / p.powi(3)).powf(0.25);
    w.max(1.22 / p.sqrt())
}

// Several uploads through one narrow place where packets can wait for `room` ms only:
// what gets lost there is their own doing. They must share the line, and no more than one
// in a hundred may be sent for nothing.
pub fn narrow(rtt: u64, room: u64, rate: u64, flows: usize) -> Result<String, String> {
    let way = Way { rate, queue: rate / 8 * room / 1000, delay: rtt * 500, ..Way::default() };
    let back = Way { rate, queue: 1 << 20, delay: rtt * 500, ..Way::default() };
    let scripts = (0..flows).map(|i| { let mut s = Script::plain(i as u64, 1 << 40, 0); s.down_after = 0; s.start = i as u64 * 20_000; s }).collect();
    let plan = Plan { seed: rtt * 1000 + room, smol: false, six: false, mtu: 1420, mtu_b: 1420, up: way, down: back, lag: 1000,
        scripts, buffers: 16 << 20, ack_delay: Some(20), break_from: 0, break_for: 0, plain: 0, blind: 0.0, limit: u64::MAX };
    let mut w = World::new(plan, false);
    let end = 40_000_000;
    while w.t < end { w.step()? }
    let each: Vec<f64> = w.b_all().iter().map(|g| *g as f64 * 8.0 / end as f64).collect();
    let (sum, dropped) = (each.iter().sum::<f64>(), 100.0 * w.up.full as f64 / w.up.sent as f64);
    w.drop_all();
    let l = format!("{:3} Mbit/s, {rtt} ms, room for {room} ms, {flows} at once: {sum:.1} Mbit/s, {dropped:.2}% dropped, each {}", rate / 1_000_000, each.iter().map(|x| format!("{x:.1}")).collect::<Vec<_>>().join(" "));
    let least = each.iter().cloned().fold(f64::MAX, f64::min);
    if sum < rate as f64 / 1e6 * 0.4 || dropped > 1.0 || least * flows as f64 * 2.5 < sum { Err(l) } else { Ok(l) }
}

pub fn run(rtt: u64, loss: f64, rate: u64, up: bool, smol: bool, secs: u64, trace: bool) -> Result<Row, String> {
    let bdp = rate / 8 * rtt / 1000;
    let way = Way { rate, queue: bdp.max(100_000).min(6_000_000), delay: rtt * 500, loss, ..Way::default() };
    let back = Way { rate, queue: 1 << 20, delay: rtt * 500, loss: 0.0, ..Way::default() };
    let n = 1 << 40;
    let mut s = Script::plain(0, if up { n } else { 0 }, if up { 0 } else { n });
    s.down_after = 0;
    let plan = Plan {
        seed: rtt * 1000 + (loss * 1e6) as u64 + rate, smol, six: false, mtu: 1420, mtu_b: 1420, up: if up { way.clone() } else { back.clone() }, down: if up { back } else { way }, lag: 1000,
        scripts: vec![s], buffers: 16 << 20, ack_delay: Some(20), break_from: 0, break_for: 0, plain: 0, blind: 0.0, limit: u64::MAX,
    };
    let mut w = World::new(plan, trace);
    let end = secs * 1_000_000;
    let every = crate::EVERY.load(std::sync::atomic::Ordering::Relaxed);
    let mut next = 0;
    while w.t < end {
        w.step()?;
        if every > 0 && w.t >= next {
            println!("{:>9.1} got {:>10} full {} {}\n            {}", w.t as f64 / 1000.0, if up { w.b_got() } else { w.a.apps[0].got }, if up { w.up.full } else { w.down.full }, w.show_sender(up), w.show_taker(up));
            next = w.t + every * 1000;
        }
    }
    let got = if up { w.b_got() } else { w.a.apps[0].got };
    let mbit = got as f64 * 8.0 / (end as f64 - rtt as f64 * 1000.0);
    let line = rate as f64 / 1e6 * 1380.0 / 1420.0;
    let may = (cubic(rtt as f64 / 1000.0, loss) * 1380.0 * 8.0 / (rtt as f64 * 1000.0)).min(line);
    let l = if up { &w.up } else { &w.down };
    let (a, t) = w.count_sender(up);
    let stall = if up { w.b_longest() } else { w.a.apps[0].longest } / 1000;
    let note = format!("sent {} lost {} full {} queue {} KB", l.sent, l.lost, l.full, l.most / 1000);
    w.drop_all();
    Ok(Row { rtt, loss, rate, up, smol, mbit, may, line, again: a, timeouts: t, stall, note })
}
