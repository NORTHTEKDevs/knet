// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The tests of far.kry in virtual time. See run.sh.
mod app;
mod cases;
mod far;
mod fuzz;
mod net;
mod plan;
mod rt;
mod sim;
mod smol;
mod table;
mod verify;

use app::Script;
use net::Way;
use sim::{Plan, World};

// the port whose packets are printed
pub static EVERY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
// from this ms on the lists of segments are printed too
pub static LIST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
pub static ONLY: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

fn simple(smol: bool, up: u64, down: u64) -> Plan {
    let way = Way { rate: 100_000_000, queue: 1 << 20, delay: 50_000, ..Way::default() };
    Plan { seed: 1, smol, six: false, mtu: 1420, mtu_b: 1420, up: way.clone(), down: way, lag: 0, scripts: vec![Script::plain(0, up, down)], buffers: 1 << 20, ack_delay: Some(10), break_from: 0, break_for: 0, plain: 0, blind: 0.0, limit: 600_000_000 }
}

pub fn said(e: Box<dyn std::any::Any + Send>) -> String { e.downcast_ref::<String>().cloned().or(e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default() }

fn run(plan: Plan, trace: bool) -> Result<sim::Done, String> {
    std::panic::catch_unwind(|| World::new(plan, trace).finish()).unwrap_or_else(|e| Err(format!("panic: {}", said(e))))
}

// table <threads> [quick]
fn speeds(threads: u64, smol: bool, quick: bool) -> i32 {
    let mut todo = vec![];
    for up in [false, true] {
        for (rate, secs) in [(100u64, 30u64), (300, 20), (20, 60)] {
            for rtt in [30u64, 100, 200, 400, 800, 1200] {
                for loss in [0.0, 0.0001, 0.001, 0.01, 0.03] {
                    if rate != 100 && (loss == 0.03 || loss == 0.0001) { continue }
                    if quick && (loss == 0.0001 || loss == 0.03 || rate == 20 || (rate == 300 && (loss > 0.0 || rtt != 200))) { continue }
                    todo.push((rtt, loss, rate * 1_000_000, up, secs + rtt / 40));
                }
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let rows = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| for _ in 0..threads { s.spawn(|| loop {
        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(&(rtt, loss, rate, up, secs)) = todo.get(k) else { break };
        let r = std::panic::catch_unwind(|| table::run(rtt, loss, rate, up, smol, secs, false)).unwrap_or(Err("panic".into()));
        rows.lock().unwrap().push((k, r));
    }); });
    let mut rows = rows.into_inner().unwrap();
    rows.sort_by_key(|r| r.0);
    println!("way   line  rtt    loss     Mbit/s   possible  share  again  timeouts  longest wait");
    let (mut bad, mut good) = (0, 0);
    for (k, r) in rows {
        match r {
            Ok(r) => {
                let l = format!("{:4} {:5} {:5} {:7.3}% {:9.1} {:9.1} {:5.0}% {:7} {:4} {:6}   {}", if r.up { "up" } else { "down" }, r.rate / 1_000_000, r.rtt, r.loss * 100.0, r.mbit, r.may, 100.0 * r.mbit / r.may, r.again, r.timeouts, r.stall, r.note);
                if let Some(e) = r.bad() { println!("FAILED {l}   {e}"); bad += 1 } else { println!("{l}"); good += 1 }
            }
            Err(e) => { println!("FAILED {:?}: {e}", todo[k]); bad += 1 }
        }
    }
    if !smol {
        for (rtt, room, rate, flows) in [(150, 5, 100u64, 1), (150, 5, 10, 1), (150, 20, 100, 2), (100, 20, 20, 4), (150, 60, 100, 2)] {
            match std::panic::catch_unwind(|| table::narrow(rtt, room, rate * 1_000_000, flows)).unwrap_or(Err("panic".into())) {
                Ok(l) => { println!("narrow {l}"); good += 1 }
                Err(l) => { println!("FAILED narrow {l}"); bad += 1 }
            }
        }
    }
    println!("{good} of {} ways fast enough, fair and without a stall", good + bad);
    bad
}

// sim <first seed> <how many> <threads>
fn many(from: u64, count: u64, threads: u64) -> i32 {
    std::panic::set_hook(Box::new(|_| {}));
    let next = std::sync::atomic::AtomicU64::new(from);
    let bad = std::sync::Mutex::new(vec![]);
    let sum = std::sync::Mutex::new((0u64, 0u64, 0i64, 0i64, 0u64, 0i64, 0u64));
    let begin = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= from + count { break }
                let p = plan::plan(k);
                let t = std::time::Instant::now();
                let r = run(p, false);
                let took = t.elapsed().as_secs_f64();
                if took > 5.0 { println!("seed {k} took {took:.1} s") }
                match r {
                    Ok(d) => { let mut x = sum.lock().unwrap(); x.0 += d.time; x.1 += d.up.0 + d.down.0; x.2 += d.again + d.again_b; x.3 += d.timeouts + d.timeouts_b; x.4 += d.up.1 + d.up.2 + d.down.1 + d.down.2; x.5 += d.wrong + d.wrong_b; x.6 += d.moves }
                    Err(e) => { println!("seed {k}: {e}"); bad.lock().unwrap().push(k) }
                }
            });
        }
    });
    let x = sum.lock().unwrap();
    let mut b = bad.lock().unwrap();
    b.sort();
    println!("{} of {count} right; {} s of network, {} packets, {} lost, {} sent again, {} timeouts, {} false alarms, {} calls from another port; {:.1} s", count - b.len() as u64, x.0 / 1_000_000, x.1, x.4, x.2, x.3, x.5, x.6, begin.elapsed().as_secs_f64());
    if b.is_empty() { 0 } else { println!("failed: {b:?}"); 1 }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let what = a.get(1).map(|s| s.as_str()).unwrap_or("");
    let trace = a.iter().any(|x| x == "trace");
    let n = |i: usize| a.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
    let only = a.iter().find_map(|x| x.strip_prefix("only=")).and_then(|x| x.parse().ok());
    if let Some(p) = a.iter().find_map(|x| x.strip_prefix("every=")).and_then(|x| x.parse().ok()) { EVERY.store(p, std::sync::atomic::Ordering::Relaxed) }
    if let Some(p) = a.iter().find_map(|x| x.strip_prefix("list=")).and_then(|x| x.parse().ok()) { LIST.store(p, std::sync::atomic::Ordering::Relaxed) }
    if let Some(p) = a.iter().find_map(|x| x.strip_prefix("close=")).and_then(|x| x.parse().ok()) { fuzz::CLOSE.store(p, std::sync::atomic::Ordering::Relaxed) }
    if let Some(p) = only { ONLY.store(p, std::sync::atomic::Ordering::Relaxed) }
    match what {
        "simple" => println!("{:?}", run(simple(a[2] == "smol", n(3), n(4)), trace)),
        "one" => {
            let p = plan::plan(n(2));
            println!("{p:#?}");
            println!("{:#?}", run(p, trace));
        }
        "table" => std::process::exit(speeds(n(2).max(1), a.iter().any(|x| x == "smol"), a.iter().any(|x| x == "quick"))),
        "speed" => {
            // rtt ms, loss in 1/100000, Mbit/s, up?, seconds
            match std::panic::catch_unwind(|| table::run(n(2), n(3) as f64 / 1e5, n(4) * 1_000_000, a[5] == "up", a.iter().any(|x| x == "smol"), n(6), trace)) {
                Ok(Ok(r)) => println!("{:.1} Mbit/s of {:.1} (line {:.1}), {} again, {} timeouts, {}", r.mbit, r.may, r.line, r.again, r.timeouts, r.note),
                e => println!("{:?}", e.map(|r| r.map(|_| ()))),
            }
        }
        "cases" => { std::panic::set_hook(Box::new(|_| {})); std::process::exit(cases::all()) }
        "fuzz" => std::process::exit(fuzz::many(n(2), n(3), n(4).max(1), n(5).max(1))),
        "sim" => std::process::exit(many(n(2), n(3), n(4).max(1))),
        _ => { eprintln!("what?"); std::process::exit(2) }
    }
}
