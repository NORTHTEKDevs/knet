// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// A network and its connections out of a number.
use crate::app::{End, Script};
use crate::net::{Rng, Way};
use crate::sim::Plan;

fn way(r: &mut Rng, delay: u64, rate: u64, weak: bool, mtu: usize) -> Way {
    let bdp = rate / 8 * (2 * delay) / 1_000_000;
    let queue = r.wide((bdp / 10).max(12_000), (bdp * 2).max(100_000));
    let mut w = Way { rate, queue, delay, mtu, ..Way::default() };
    let most = if weak { 0.03 } else { 0.15 };
    if r.chance(0.5) { w.loss = (r.wide(10, (most * 100_000.0) as u64) as f64) / 100_000.0 }
    if r.chance(0.25) {
        w.burst_for = r.wide(50, if weak { 2000 } else { 400_000 });
        w.burst = r.wide(10, if weak { 200 } else { 1000 }) as f64 / 100_000.0;
    }
    if r.chance(0.4) { w.jitter = r.below(delay / 2 + 1) }
    if r.chance(0.35) { w.late = r.wide(10, if weak { 1000 } else { 20_000 }) as f64 / 100_000.0; w.late_by = r.range(1000, 1000 + delay) }
    if r.chance(0.2) { w.twice = r.wide(10, 5000) as f64 / 100_000.0; if w.late_by == 0 { w.late_by = 1000 + delay / 2 } }
    if r.chance(0.2) { w.bad = r.wide(10, 3000) as f64 / 100_000.0 }
    w.icmp = r.chance(0.7);
    w
}

// What a connection may reach on this way, bytes per second.
pub fn fair(w: &Way, back: &Way, mss: f64) -> f64 {
    let rtt = ((w.delay + back.delay + w.jitter / 2 + back.jitter / 2) as f64 / 1e6).max(0.001);
    let bursts = w.burst; // a row of losses is one event for the sender
    let p = w.loss + bursts + w.bad + 1e-9;
    let m = mss * 1.0 / (rtt * p.sqrt());
    (w.rate as f64 / 8.0).min(m)
}

pub fn plan(seed: u64) -> Plan {
    let mut r = Rng(seed.wrapping_mul(0xD1342543DE82EF95) ^ 0xF00D);
    let smol = r.chance(0.35);
    let six = r.chance(0.3);
    let mtu = if six { r.pick(&[1280, 1420, 1500, 1400]) } else { r.pick(&[576, 1280, 1380, 1420, 1420, 1500]) } as usize;
    let mtu_b = if six { r.pick(&[1280, 1420, 1500]) } else { r.pick(&[576, 1300, 1420, 1500, 1500]) } as usize;
    let narrow = if r.chance(0.15) { if six { 1280 } else { r.range(600, 1400) as usize } } else { 65535 };
    let rtt = r.wide(1000, 1_200_000);
    let d1 = rtt * r.range(20, 80) / 100;
    let rate = r.wide(200_000, 400_000_000);
    let rate_up = if r.chance(0.5) { rate } else { r.wide(100_000, 100_000_000) };
    let up = way(&mut r, d1, rate_up, smol, narrow);
    // smoltcp does not learn what a path carries
    let down = way(&mut r, rtt - d1, rate, smol, if smol { 65535 } else { narrow });
    let lag = r.pick(&[0, 0, 1000, 16_000]);
    let n = if r.chance(0.7) { 1 } else { r.wide(2, 60) };
    let mss = mtu.min(mtu_b).min(narrow) as f64 - 60.0;
    let (fu, fd) = (fair(&up, &down, mss), fair(&down, &up, mss));
    // about half a minute's worth, not more than 24 MB
    let most = |f: f64| ((f * 30.0) as u64).clamp(1000, 24_000_000) / n;
    let (mut mu, mut md) = (most(fu), most(fd));
    let buffers = r.pick(&[4096, 65536, 262_144, 1 << 20]);
    if smol {
        // its window is its buffer, and it mends one hole after the other
        let trips = 30_000_000 / rtt.max(1000);
        mu = mu.min(buffers * trips / 2 / n).max(1);
        md = md.min(buffers * trips / 2 / n).min(3_000_000 / n).max(1);
    }
    let mut scripts = vec![];
    let mut at = 0;
    for i in 0..n {
        let mut s = Script::plain(i, 0, 0);
        match r.below(5) {
            0 => { s.up = r.wide(1, 2000); s.down = r.wide(1, md); }
            1 => { s.up = r.wide(1, mu); s.down = r.wide(1, 2000); }
            2 => { s.up = r.wide(1, mu); s.down = r.wide(1, md); s.down_after = 0 }
            3 => { s.up = r.wide(1, mu); s.down = r.wide(1, md); s.down_after = r.below(s.up + 1); }
            _ => { s.up = r.wide(1, mu); s.down = r.wide(1, md); s.up_after = r.below(s.down + 1); s.down_after = 0 }
        }
        if r.chance(0.03) { s.up = 0; s.down_after = 0 }
        if r.chance(0.03) && s.up_after == 0 { s.down = 0 }
        if r.chance(0.3) { s.end_a = End::Theirs } else if r.chance(0.3) { s.end_b = End::Theirs }
        if r.chance(0.05) { s.end_a = End::Break(r.below(s.down + 1)) } else if r.chance(0.05) { s.end_b = End::Break(r.below(s.up + 1)) }
        else if r.chance(0.05) && s.up_after == 0 { s.end_a = End::Drop(r.below(s.up + 1)) }
        if r.chance(0.15) { s.speed_a = r.wide(5, 5000).max(s.down / 60_000) }
        // smoltcp throws away what was not read ten seconds after the end
        if r.chance(0.15) { s.speed_b = r.wide(5, 5000).max(s.up / if smol { 5_000 } else { 60_000 }) }
        if r.chance(0.4) { s.hold = r.wide(1, 50) }
        if r.chance(0.15) { s.pause = r.wide(100, 200_000); s.piece = r.wide(1, 20_000).max((s.up + s.down) / 200) }
        s.start = at;
        at += if r.chance(0.5) { 0 } else { r.below(300_000) };
        scripts.push(s);
    }
    let mut p = Plan {
        seed, smol, six, mtu, mtu_b, up, down, lag, scripts, buffers: buffers as usize,
        ack_delay: r.pick(&[None, Some(10), Some(40)]), break_from: 0, break_for: 0, plain: 0, blind: 0.0, limit: 0,
    };
    if r.chance(0.1) { p.break_from = r.below(20_000_000); p.break_for = r.range(500_000, 25_000_000) }
    if r.chance(0.2) { p.plain = r.range(1, 7) as u8 }
    if p.plain & 3 != 0 {
        // 64 KB in a round trip at most, and one hole after the other
        let lost = p.up.loss + p.up.bad + p.up.burst + p.down.loss + p.down.bad + p.down.burst;
        let each = (rtt as f64 / 40.0).max(if p.plain & 1 != 0 { lost * 2.0 * (rtt as f64 + 300_000.0) } else { 0.0 }).max(50.0);
        let most = (100_000_000.0 / each * 500.0) as u64 / n + 1;
        for s in &mut p.scripts {
            s.up = s.up.min(most);
            s.down = s.down.min(most);
            s.up_after = s.up_after.min(s.down);
            s.down_after = s.down_after.min(s.up);
            if let End::Break(k) | End::Drop(k) = &mut s.end_a { *k = (*k).min(s.up.min(s.down)) }
            if let End::Break(k) | End::Drop(k) = &mut s.end_b { *k = (*k).min(s.up.min(s.down)) }
        }
    }
    if r.chance(0.1) { p.blind = r.pick(&[0.001, 0.05, 1.0]) }
    p.limit = 1_800_000_000;
    p
}
