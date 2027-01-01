// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// far.kry as a Rust type. Packets go in from blocks of exactly their size.
use crate::rt::mem;

extern "C-unwind" {
    pub fn far_new() -> i64;
    fn far_net(f: i64, v4: i64, v6: i64, mtu: i64);
    fn far_input(f: i64, p: i64, n: i64, now: i64);
    fn far_output(f: i64, out: i64, now: i64) -> i64;
    fn far_due(f: i64, now: i64) -> i64;
    fn far_tcp(f: i64, a: i64, port: i64, now: i64) -> i64;
    fn far_state(f: i64, c: i64) -> i64;
    fn far_why(f: i64, c: i64) -> i64;
    fn far_room(f: i64, c: i64, at: i64) -> i64;
    fn far_put(f: i64, c: i64, n: i64, now: i64);
    fn far_finish(f: i64, c: i64, now: i64);
    fn far_ready(f: i64, c: i64, at: i64) -> i64;
    fn far_take(f: i64, c: i64, n: i64, now: i64);
    fn far_close(f: i64, c: i64, now: i64);
    fn far_udp(f: i64) -> i64;
    fn far_udp_send(f: i64, u: i64, a: i64, port: i64, p: i64, n: i64, now: i64) -> u8;
    fn far_udp_next(f: i64, u: i64, at: i64, from: i64) -> i64;
    fn far_udp_take(f: i64, u: i64);
    fn far_udp_close(f: i64, u: i64);
    fn far_changed(f: i64) -> i64;
    pub fn far_free(f: i64);
    fn far_count(f: i64, what: i64) -> i64;
}

pub type Addr = [u8; 16];

pub fn v4(a: u8, b: u8, c: u8, d: u8) -> Addr { [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, a, b, c, d] }
pub fn v6(last: u8) -> Addr { [0x2a, 0x0d, 0x1a, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, last] }

pub struct Far {
    pub f: i64,
    out: i64,
    room: usize,
    at: i64,
    a: i64,
    pub inputs: u64,
    pub outputs: u64,
}

// The places of the fields, out of the source: only for the print of a run.
pub fn places() -> &'static std::collections::HashMap<String, i64> {
    static T: std::sync::OnceLock<std::collections::HashMap<String, i64>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let s = std::fs::read_to_string(std::env::var("FAR_KRY").unwrap_or("far.obj.d/src/far.kry".into())).unwrap_or_default();
        s.lines().filter_map(|l| { let l = l.strip_prefix("const ").or(l.strip_prefix("let "))?; let (n, v) = l.split("//").next()?.split_once('=')?; Some((n.split(':').next()?.trim().to_string(), v.trim().parse().ok()?)) }).collect()
    })
}

impl Far {
    pub fn show(&self, c: i64) -> String {
        let p = places();
        let (Some(at), Some(size)) = (p.get("FX_CONNS"), p.get("FC_SIZE")) else { return "no places".into() };
        let at = unsafe { *((self.f + at) as *const i64) } + ((c & 4095) - 1) * size;
        let g = |n: &str| p.get(n).map(|o| unsafe { *((at + o) as *const i64) }).unwrap_or(-9);
        format!("ca {} cwnd {} ssth {} fly {} lo {} hi {} una {} nxt {} srtt {} rto {} back {} kind {} at {} credit {} gone {} css {} min {} prr {}/{} wnd {} wait {} limit {} flags {}", g("FC_CA"), g("FC_CWND"), g("FC_SSTH"), g("FC_FLYB"), g("FC_LO"), g("FC_HI"), g("FC_UNA"), g("FC_NXT"), g("FC_SRTT"), g("FC_RTO"), g("FC_BACK"), g("FC_LOSSKIND"), g("FC_LOSSAT"), g("FC_CREDIT") >> 8, g("FC_GONE"), g("FC_HSCSS"), g("FC_RTTMIN"), g("FC_PRROUT"), g("FC_PRRIN"), g("FC_WND"), g("FC_TXIN") - g("FC_NXT"), g("FC_LIMIT"), g("FC_FLAGS"))
    }
    pub fn show_in(&self, c: i64) -> String {
        let p = places();
        let (Some(at), Some(size)) = (p.get("FX_CONNS"), p.get("FC_SIZE")) else { return "no places".into() };
        let at = unsafe { *((self.f + at) as *const i64) } + ((c & 4095) - 1) * size;
        let g = |n: &str| p.get(n).map(|o| unsafe { *((at + o) as *const i64) }).unwrap_or(-9);
        format!("in: next {} out {} edge +{} limit {} holes {} min {} was {} every {}", g("FC_RXNXT"), g("FC_RXOUT"), g("FC_EDGE") - g("FC_RXNXT"), g("FC_LIMIT"), g("FC_OOON"), g("FC_RTTMIN"), g("FC_MEASWAS"), g("FC_EVERY"))
    }
    // The segments under way, one per line.
    pub fn list(&self, c: i64) -> String {
        let p = places();
        let at = unsafe { *((self.f + p["FX_CONNS"]) as *const i64) } + ((c & 4095) - 1) * p["FC_SIZE"];
        let r = |a: i64| unsafe { *(a as *const i64) };
        let g = |n: &str| r(at + p[n]);
        let (lo, hi, cap) = (g("FC_LO"), g("FC_HI"), g("FC_SEGCAP"));
        let mut l = format!("fly {} {} gone {} {} lo {lo} hi {hi}", g("FC_FLY"), r(at + p["FC_FLY"] + 8), g("FC_GONE"), r(at + p["FC_GONE"] + 8));
        for i in lo..hi {
            let s = g("FC_SEGS") + (i & (cap - 1)) * p["FS_SIZE"];
            l += &format!("\n   {}: {}+{} flags {} at {} no {} next {} prev {}", i + 1, r(s), r(s + 8), r(s + 16), r(s + 24), r(s + 32), r(s + 40), r(s + 48));
        }
        l
    }
    pub fn new(a4: Option<Addr>, a6: Option<Addr>, mtu: usize) -> Far {
        unsafe {
            let f = far_new();
            let me = Far { f, out: mem().alloc(mtu), room: mtu, at: mem().alloc(8), a: mem().alloc(24), inputs: 0, outputs: 0 };
            me.net(a4, a6, mtu);
            me
        }
    }
    pub fn net(&self, a4: Option<Addr>, a6: Option<Addr>, mtu: usize) {
        let (p, q) = (mem().alloc(16), mem().alloc(16));
        unsafe {
            if let Some(a) = a4 { *(p as *mut Addr) = a }
            if let Some(a) = a6 { *(q as *mut Addr) = a }
            far_net(self.f, if a4.is_some() { p } else { 0 }, q, mtu as i64);
        }
        mem().free(p, 16);
        mem().free(q, 16);
    }
    pub fn input(&mut self, p: &[u8], now: i64) {
        self.inputs += 1;
        let n = p.len().max(1);
        let b = mem().alloc(n);
        unsafe {
            std::ptr::copy_nonoverlapping(p.as_ptr(), b as *mut u8, p.len());
            far_input(self.f, b, p.len() as i64, now);
        }
        mem().free(b, n);
    }
    pub fn output(&mut self, now: i64) -> Option<Vec<u8>> {
        let n = unsafe { far_output(self.f, self.out, now) };
        assert!(n >= 0 && n as usize <= self.room, "a packet of {n} bytes");
        if n == 0 { return None }
        self.outputs += 1;
        Some(unsafe { std::slice::from_raw_parts(self.out as *const u8, n as usize) }.to_vec())
    }
    pub fn due(&self, now: i64) -> i64 {
        let d = unsafe { far_due(self.f, now) };
        assert!((0..=1000).contains(&d), "due in {d}");
        d
    }
    fn addr(&self, a: &Addr) -> i64 {
        unsafe { *(self.a as *mut Addr) = *a };
        self.a
    }
    pub fn tcp(&self, a: &Addr, port: u16, now: i64) -> i64 { unsafe { far_tcp(self.f, self.addr(a), port as i64, now) } }
    pub fn state(&self, c: i64) -> i64 { unsafe { far_state(self.f, c) } }
    pub fn why(&self, c: i64) -> i64 { unsafe { far_why(self.f, c) } }
    pub fn room(&self, c: i64) -> Option<(i64, usize)> {
        let n = unsafe { far_room(self.f, c, self.at) };
        assert!(n >= 0);
        if n == 0 { None } else { Some((unsafe { *(self.at as *const i64) }, n as usize)) }
    }
    pub fn put(&self, c: i64, n: usize, now: i64) { unsafe { far_put(self.f, c, n as i64, now) } }
    pub fn finish(&self, c: i64, now: i64) { unsafe { far_finish(self.f, c, now) } }
    pub fn ready(&self, c: i64) -> Option<(i64, usize)> {
        let n = unsafe { far_ready(self.f, c, self.at) };
        assert!(n >= 0);
        if n == 0 { None } else { Some((unsafe { *(self.at as *const i64) }, n as usize)) }
    }
    pub fn take(&self, c: i64, n: usize, now: i64) { unsafe { far_take(self.f, c, n as i64, now) } }
    pub fn close(&self, c: i64, now: i64) { unsafe { far_close(self.f, c, now) } }
    pub fn udp(&self) -> i64 { unsafe { far_udp(self.f) } }
    pub fn udp_send(&self, u: i64, a: &Addr, port: u16, p: &[u8], now: i64) -> bool {
        let n = p.len().max(1);
        let b = mem().alloc(n);
        let r = unsafe {
            std::ptr::copy_nonoverlapping(p.as_ptr(), b as *mut u8, p.len());
            far_udp_send(self.f, u, self.addr(a), port as i64, b, p.len() as i64, now) & 1 == 1
        };
        mem().free(b, n);
        r
    }
    pub fn udp_next(&self, u: i64) -> Option<(Vec<u8>, Addr, u16)> {
        unsafe {
            let n = far_udp_next(self.f, u, self.at, self.a);
            if n < 0 { return None }
            let p = *(self.at as *const i64);
            mem().range(p, n as usize, "read");
            let v = std::slice::from_raw_parts(p as *const u8, n as usize).to_vec();
            Some((v, *(self.a as *const Addr), *((self.a + 16) as *const i64) as u16))
        }
    }
    pub fn udp_take(&self, u: i64) { unsafe { far_udp_take(self.f, u) } }
    pub fn udp_close(&self, u: i64) { unsafe { far_udp_close(self.f, u) } }
    pub fn changed(&self) -> i64 { unsafe { far_changed(self.f) } }
    pub fn count(&self, what: i64) -> i64 { unsafe { far_count(self.f, what) } }
    pub fn free(self) {
        unsafe { far_free(self.f) }
        mem().free(self.out, self.room);
        mem().free(self.at, 8);
        mem().free(self.a, 24);
    }
}
