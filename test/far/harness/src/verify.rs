// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Looks into far.kry: do its lists, counters and buffers fit together?
use crate::far::{places, Far};
use crate::rt::mem;

fn r(a: i64) -> i64 { mem().small(a, 8, "look"); unsafe { *(a as *const i64) } }

macro_rules! fields {
    ($($n:ident)*) => {
        #[allow(non_snake_case)]
        pub struct Off { $(pub $n: i64),* }
        fn off() -> &'static Off {
            static T: std::sync::OnceLock<Off> = std::sync::OnceLock::new();
            T.get_or_init(|| { let p = places(); Off { $($n: *p.get(stringify!($n)).expect(stringify!($n))),* } })
        }
    };
}
fields!(FX_CONNS FX_LIVE FX_HEAP FX_HEAPN FX_USED FX_SPARES FX_SPARE FX_FRAGS FX_PORTS FX_FREE FX_FRESH FX_FLOWS FX_MADE FX_MADEN FX_MADEB
    FC_SIZE FC_ID FC_STATE FC_FLAGS FC_HPOS FC_DUE FC_LPORT FC_UNA FC_NXT FC_TOP FC_TXIN FC_SEGS FC_SEGCAP FC_LO FC_HI FC_FLY FC_GONE FC_FLYB FC_SACKN
    FC_CWND FC_MSS FC_RXNXT FC_RXOUT FC_EDGE FC_OOO FC_OOOCAP FC_OOON FC_TX FC_RX FC_LOSSAT FC_ACKAT FC_SENDAT FC_WUPAT FC_IDLEAT FC_NEXT FC_SBASE FC_RBASE FC_WNDMAX FC_RPORT
    FS_SIZE FD_TAB FD_CAP FD_LO FD_N FU_SIZE FU_ID FU_PEERCAP FU_FIRST FU_BYTES);

const PIECE: i64 = 32768;

// What a peer would like to know about a connection.
#[derive(Clone, Copy, Debug)]
pub struct Nums { pub state: i64, pub una: i64, pub nxt: i64, pub top: i64, pub rx: i64, pub out: i64, pub edge: i64, pub sbase: i64, pub rbase: i64, pub wndmax: i64, pub segs: i64, pub holes: i64, pub me: u16, pub port: u16 }
pub fn nums(f: &Far, c: i64) -> Option<Nums> {
    let o = off();
    let at = r(f.f + o.FX_CONNS) + ((c & 4095) - 1) * o.FC_SIZE;
    if r(at + o.FC_ID) != c { return None }
    let g = |a: i64| r(at + a);
    Some(Nums { state: g(o.FC_STATE), una: g(o.FC_UNA), nxt: g(o.FC_NXT), top: g(o.FC_TOP), rx: g(o.FC_RXNXT), out: g(o.FC_RXOUT), edge: g(o.FC_EDGE), sbase: g(o.FC_SBASE), rbase: g(o.FC_RBASE), wndmax: g(o.FC_WNDMAX), segs: g(o.FC_HI) - g(o.FC_LO), holes: g(o.FC_OOON), me: g(o.FC_LPORT) as u16, port: g(o.FC_RPORT) as u16 })
}

// The pieces of one direction; from..to must be there.
fn pieces(d: i64, must: &[(i64, i64)], what: &str) -> Result<i64, String> {
    let o = off();
    let (tab, cap, lo, n) = (r(d + o.FD_TAB), r(d + o.FD_CAP), r(d + o.FD_LO), r(d + o.FD_N));
    let mut have = 0;
    for k in 0..cap { if r(tab + k * 8) != 0 { have += 1 } }
    if have != n { return Err(format!("{what}: {n} pieces counted, {have} there")) }
    for &(from, to) in must {
        if from >= to { continue }
        let mut k = from >> 15;
        while k << 15 < to {
            if k < lo || k >= lo + cap { return Err(format!("{what}: bytes {from}..{to} outside of the table ({lo} + {cap})")) }
            let p = r(tab + (k & (cap - 1)) * 8);
            if p == 0 { return Err(format!("{what}: no piece for bytes {from}..{to}")) }
            mem().range(p, PIECE as usize, "look");
            k += 1;
        }
    }
    Ok(n * PIECE + if tab != d + 32 { cap * 8 } else { 0 })
}

pub fn conn(c: i64) -> Result<i64, String> {
    let o = off();
    let g = |a: i64| r(c + a);
    let state = g(o.FC_STATE);
    let (una, nxt, top, txin, flags) = (g(o.FC_UNA), g(o.FC_NXT), g(o.FC_TOP), g(o.FC_TXIN), g(o.FC_FLAGS));
    let mut bytes = 0;
    let (lo, hi, cap) = (g(o.FC_LO), g(o.FC_HI), g(o.FC_SEGCAP));
    let segs = g(o.FC_SEGS);
    if hi < lo || hi - lo > cap { return Err(format!("segments {lo} to {hi}, {cap} places")) }
    bytes += cap * o.FS_SIZE;
    if state == 3 {
        if !(una <= nxt && nxt <= top && nxt <= txin + (flags >> 1 & 1)) { return Err(format!("una {una} nxt {nxt} top {top} of {txin}")) }
        let (mut fly, mut flyb, mut gone, mut sacked, mut at) = (0, 0, 0, 0, una);
        for i in lo..hi {
            let s = segs + (i & (cap - 1)) * o.FS_SIZE;
            let (p, n, fl) = (r(s), r(s + 8), r(s + 16));
            if p != at || n < 1 { return Err(format!("segment {i}: {p}+{n}, expected at {at}")) }
            at += n;
            match fl & 11 { 8 => { fly += 1; flyb += n } 2 => gone += 1, 1 => sacked += 1, _ => return Err(format!("segment {i} has flags {fl}")) }
        }
        if hi > lo && at != nxt { return Err(format!("segments end at {at}, sent up to {nxt}")) }
        if hi == lo && una != nxt { return Err(format!("nothing under way, but una {una} nxt {nxt}")) }
        if flyb != g(o.FC_FLYB) { return Err(format!("{flyb} bytes fly, counted {}", g(o.FC_FLYB))) }
        if sacked != g(o.FC_SACKN) { return Err(format!("{sacked} confirmed, counted {}", g(o.FC_SACKN))) }
        for (list, want, bit) in [(o.FC_FLY, fly, 8), (o.FC_GONE, gone, 2)] {
            let (mut i, mut prev, mut n) = (g(list), 0, 0);
            while i != 0 {
                if i - 1 < lo || i - 1 >= hi { return Err(format!("list {bit} holds {i} outside {lo}..{hi}")) }
                let s = segs + ((i - 1) & (cap - 1)) * o.FS_SIZE;
                if r(s + 16) & 11 != bit || r(s + 48) != prev { return Err(format!("list {bit} is broken at {i}")) }
                if bit == 2 && i < prev { return Err("given up, but not in order".into()) }
                prev = i;
                i = r(s + 40);
                n += 1;
                if n > want { break }
            }
            if n != want || g(list + 8) != prev { return Err(format!("list {bit}: {n} of {want}, last {} not {prev}", g(list + 8))) }
        }
        if g(o.FC_CWND) < 1 { return Err(format!("cwnd {}", g(o.FC_CWND))) }
    } else if hi != lo && state != 1 && state != 2 { return Err(format!("state {state} with segments")) }
    let mut must = vec![];
    let (rx, rout, edge) = (g(o.FC_RXNXT), g(o.FC_RXOUT), g(o.FC_EDGE));
    if rout > rx || (state == 3 && rx > edge) { return Err(format!("received {rx}, taken {rout}, allowed {edge}")) }
    // after far_close bytes are only counted
    if flags & 1 == 0 { must.push((rout, rx)) }
    let n = g(o.FC_OOON);
    if n > g(o.FC_OOOCAP) { return Err(format!("{n} ranges in {} places", g(o.FC_OOOCAP))) }
    if g(o.FC_OOO) != 0 { bytes += 256 + g(o.FC_OOOCAP) * 16 }
    let mut last = rx;
    for i in 0..n {
        let p = g(o.FC_OOO) + 256 + i * 16;
        let (a, b) = (r(p), r(p + 8));
        if a <= last || b <= a || b > edge { return Err(format!("range {i} of {n}: {a}..{b} after {last}, allowed {edge}")) }
        last = b;
        must.push((a, b));
    }
    bytes += pieces(c + o.FC_RX, &must, "in")?;
    bytes += pieces(c + o.FC_TX, &[(if state >= 3 { una.clamp(0, txin) } else { 0 }, if state == 3 || state < 3 { txin } else { 0 })], "out")?;
    Ok(bytes)
}

pub fn dump(f: &Far, i: i64) -> String {
    let o = off();
    let c = r(f.f + o.FX_CONNS) + (i - 1) * o.FC_SIZE;
    let g = |a: i64| r(c + a);
    let mut l = format!("connection {i}: state {} flags {} received {} taken {} allowed {} ranges", g(o.FC_STATE), g(o.FC_FLAGS), g(o.FC_RXNXT), g(o.FC_RXOUT), g(o.FC_EDGE));
    for k in 0..g(o.FC_OOON) { let p = g(o.FC_OOO) + 256 + k * 16; l += &format!(" {}..{}", r(p), r(p + 8)) }
    let d = c + o.FC_RX;
    l += &format!(" pieces from {}:", r(d + o.FD_LO));
    for k in 0..r(d + o.FD_CAP) { l += if r(r(d + o.FD_TAB) + k * 8) != 0 { " x" } else { " -" } }
    l
}

// `base`: what the runtime had given out when the tables were empty, less what far.kry counted.
pub fn all(f: &Far, base: usize) -> Result<(), String> {
    let o = off();
    let g = |a: i64| r(f.f + a);
    let (conns, live) = (g(o.FX_CONNS), g(o.FX_LIVE));
    let mut n = 0;
    let mut used = 0;
    let heap = g(o.FX_HEAP);
    for i in 0..g(o.FX_FRESH) {
        let c = conns + i * o.FC_SIZE;
        let state = r(c + o.FC_STATE);
        if state == 0 { if r(c + o.FC_HPOS) != 0 { return Err(format!("{i} is free but in the heap")) } continue }
        n += 1;
        used += conn(c).map_err(|e| format!("connection {}: {e}", i + 1))?;
        let h = r(c + o.FC_HPOS) - 1;
        if h < 0 || h >= g(o.FX_HEAPN) { return Err(format!("{i} is not in the heap")) }
        let key = r(heap + h * 8);
        if key & 4095 != i { return Err(format!("place {h} of the heap is not {i}")) }
        let due = [o.FC_LOSSAT, o.FC_ACKAT, o.FC_SENDAT, o.FC_WUPAT, o.FC_IDLEAT].iter().map(|x| r(c + x)).min().unwrap();
        if due < key >> 12 { return Err(format!("{i} is due at {due}, the heap says {}", key >> 12)) }
        if h > 0 && r(heap + (h - 1) / 2 * 8) > key { return Err("the heap is not in order".into()) }
        if state <= 4 {
            let p = (g(o.FX_PORTS) + r(c + o.FC_LPORT) * 2) as *const u16;
            if unsafe { *p } as i64 != i + 1 { return Err(format!("the port of {i} is not his")) }
        }
    }
    if n != live || g(o.FX_HEAPN) != live { return Err(format!("{n} connections, counted {live}, in the heap {}", g(o.FX_HEAPN))) }
    let mut k = g(o.FX_FREE);
    let mut free = 0;
    while k != 0 && free <= 2048 { free += 1; k = r(conns + (k - 1) * o.FC_SIZE + o.FC_NEXT) }
    if free + n != g(o.FX_FRESH) { return Err(format!("{free} free and {n} used of {}", g(o.FX_FRESH))) }
    for i in 0..512 {
        let u = g(o.FX_FLOWS) + i * o.FU_SIZE;
        if r(u + o.FU_ID) == 0 { continue }
        used += r(u + o.FU_PEERCAP) * 24;
        let mut b = r(u + o.FU_FIRST);
        let mut sum = 0;
        while b != 0 { sum += r(b + 8) + 512; used += r(b + 8) + 40; b = r(b) }
        if sum != r(u + o.FU_BYTES) { return Err(format!("flow {i}: {sum} bytes wait, counted {}", r(u + o.FU_BYTES))) }
    }
    let (mut b, mut m, mut mb) = (g(o.FX_MADE), 0, 0);
    while b != 0 { m += 1; mb += r(b + 8); used += r(b + 8) + 16; b = r(b) }
    if m != g(o.FX_MADEN) || mb != g(o.FX_MADEB) { return Err(format!("{m} packets of {mb} ready, counted {} of {}", g(o.FX_MADEN), g(o.FX_MADEB))) }
    if used != g(o.FX_USED) { return Err(format!("{used} bytes in use, counted {}", g(o.FX_USED))) }
    let mut frags = 0;
    for i in 0..16 { if r(g(o.FX_FRAGS) + i * 80 + 72) != 0 { frags += 66560 } }
    let real = used + g(o.FX_SPARES) * PIECE + frags;
    if mem().used as i64 - base as i64 != real { return Err(format!("the runtime gave out {}, far.kry knows of {real}", mem().used as i64 - base as i64)) }
    Ok(())
}
