// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The functions of the Kryos runtime that far.kry calls, on a memory of our own
// where every byte has a bit that says whether it may be touched. So a read
// behind the end of a packet, a write into a freed piece or a block that is
// never given back is found the moment it happens. Each thread has its own.
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};

extern "system" {
    fn VirtualAlloc(at: usize, n: usize, kind: u32, access: u32) -> usize;
    fn VirtualFree(at: usize, n: usize, kind: u32) -> i32;
}

const ROOM: usize = 1 << 30;
const STEP: usize = 1 << 20;

pub struct Mem {
    base: usize,
    bits: usize,
    have: usize,
    top: usize,
    dirty: usize,
    free: HashMap<usize, VecDeque<usize>>,
    live: HashMap<usize, usize>,
    pub used: usize,
    pub peak: usize,
    pub random: u64,
    pub allocs: u64,
    pub work: u64, // reads and writes, a copy counts one for 8 bytes
    pub fail_from: u64, // alloc gives nothing from the n-th time on, 0: never
    pub fail_share: u64, // of a million
}

thread_local! { static M: Cell<*mut Mem> = const { Cell::new(std::ptr::null_mut()) }; }

pub fn mem() -> &'static mut Mem {
    let p = M.with(|m| m.get());
    if !p.is_null() {
        return unsafe { &mut *p };
    }
    unsafe {
        let base = VirtualAlloc(0, ROOM, 0x2000, 4);
        let bits = VirtualAlloc(0, ROOM / 8 + 4096, 0x2000, 4);
        assert!(base != 0 && bits != 0, "no address space");
        let m = Box::into_raw(Box::new(Mem {
            base, bits, have: 0, top: 0, dirty: 0, free: HashMap::new(), live: HashMap::new(),
            used: 0, peak: 0, random: 1, allocs: 0, work: 0, fail_from: 0, fail_share: 0,
        }));
        M.with(|c| c.set(m));
        &mut *m
    }
}

impl Mem {
    // Everything back to the start. What was not freed is a leak.
    pub fn reset(&mut self, seed: u64) {
        if self.top > 0 { unsafe { std::ptr::write_bytes(self.bits as *mut u8, 0, self.top / 8 + 1) } }
        self.dirty = self.dirty.max(self.top);
        self.top = 0;
        self.free.clear();
        self.live.clear();
        self.used = 0;
        self.peak = 0;
        self.random = seed | 1;
        self.fail_from = 0;
        self.fail_share = 0;
        // much memory is only needed now and then
        if self.have > 64 * STEP {
            unsafe {
                VirtualFree(self.base, self.have, 0x4000);
                VirtualFree(self.bits, self.have / 8 + 4096, 0x4000);
            }
            self.have = 0;
            self.dirty = 0;
        }
    }

    pub fn live(&self) -> usize { self.live.len() }

    fn mark(&mut self, o: usize, n: usize, on: bool) {
        let b = self.bits as *mut u8;
        let mut i = o;
        let end = o + n;
        unsafe {
            while i < end {
                if i & 7 == 0 && end - i >= 8 {
                    let k = (end - i) / 8;
                    std::ptr::write_bytes(b.add(i / 8), if on { 255 } else { 0 }, k);
                    i += k * 8;
                } else {
                    let p = b.add(i / 8);
                    if on { *p |= 1 << (i & 7) } else { *p &= !(1 << (i & 7)) }
                    i += 1;
                }
            }
        }
    }

    pub fn alloc(&mut self, n: usize) -> i64 {
        self.allocs += 1;
        let class = (n + 47) & !15;
        let keep = if class < 4096 { 32 } else { 3 };
        let mut at = usize::MAX;
        if let Some(q) = self.free.get_mut(&class) {
            if q.len() > keep { at = q.pop_front().unwrap(); }
        }
        if at == usize::MAX {
            at = self.top;
            self.top += class;
            assert!(self.top <= ROOM, "more than a gigabyte in use");
            while self.have < self.top + 64 {
                unsafe {
                    assert!(VirtualAlloc(self.base + self.have, STEP, 0x1000, 4) != 0, "out of memory");
                    assert!(VirtualAlloc(self.bits + self.have / 8, STEP / 8 + 64, 0x1000, 4) != 0, "out of memory");
                }
                self.have += STEP;
            }
            if at < self.dirty { unsafe { std::ptr::write_bytes((self.base + at) as *mut u8, 0, class) }; }
        } else {
            unsafe { std::ptr::write_bytes((self.base + at) as *mut u8, 0, class) };
        }
        // 16 bytes that nobody may touch on each side
        let p = at + 16;
        self.mark(p, n, true);
        self.live.insert(p, n);
        self.used += n;
        self.peak = self.peak.max(self.used);
        (self.base + p) as i64
    }

    pub fn free(&mut self, p: i64, n: usize) {
        let o = (p as usize).wrapping_sub(self.base);
        match self.live.remove(&o) {
            Some(k) if k == n => {}
            Some(k) => panic!("a block of {k} bytes given back as one of {n}"),
            None => panic!("given back what was not taken, or twice ({n} bytes)"),
        }
        self.mark(o, n, false);
        self.used -= n;
        self.free.entry((n + 47) & !15).or_default().push_back(o - 16);
    }

    #[cold]
    #[inline(never)]
    fn bad(&self, p: i64, n: usize, what: &str) -> ! {
        let o = (p as usize).wrapping_sub(self.base);
        let near = self.live.iter().filter(|(a, k)| **a <= o + 64 && o <= **a + **k + 64).map(|(a, k)| format!("{k} bytes at {}", o as i64 - *a as i64)).next();
        panic!("{what} of {n} bytes outside: address {p:#x}, {}", near.unwrap_or("nothing near".into()));
    }

    #[inline(always)]
    pub fn small(&self, p: i64, n: usize, what: &str) {
        let o = (p as usize).wrapping_sub(self.base);
        if o >= self.top { self.bad(p, n, what) }
        let w = unsafe { ((self.bits + (o >> 3)) as *const u32).read_unaligned() } >> (o & 7);
        let m = (1u32 << n) - 1;
        if w & m != m { self.bad(p, n, what) }
    }

    pub fn range(&self, p: i64, n: usize, what: &str) {
        if n == 0 { return }
        let o = (p as usize).wrapping_sub(self.base);
        if o >= self.top || o + n > self.top { self.bad(p, n, what) }
        let b = self.bits as *const u8;
        let mut i = o;
        let end = o + n;
        unsafe {
            while i < end {
                if i & 63 == 0 && end - i >= 64 {
                    if *(b.add(i / 8) as *const u64) != u64::MAX { self.bad(p, n, what) }
                    i += 64;
                } else {
                    if *b.add(i / 8) & (1 << (i & 7)) == 0 { self.bad(p, n, what) }
                    i += 1;
                }
            }
        }
    }
}

pub fn next(s: &mut u64) -> u64 {
    // splitmix64
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

macro_rules! access {
    ($r:ident, $w:ident, $t:ty, $n:expr) => {
        #[no_mangle]
        pub unsafe extern "C-unwind" fn $r(p: i64) -> i64 {
            let m = mem();
            m.work += 1;
            m.small(p, $n, "read");
            (p as *const $t).read_unaligned() as i64
        }
        #[no_mangle]
        pub unsafe extern "C-unwind" fn $w(p: i64, v: i64) {
            let m = mem();
            m.work += 1;
            m.small(p, $n, "write");
            (p as *mut $t).write_unaligned(v as $t)
        }
    };
}
access!(kryos_ffi_read_i8, kryos_ffi_write_i8, i8, 1);
access!(kryos_ffi_read_i16, kryos_ffi_write_i16, i16, 2);
access!(kryos_ffi_read_i32, kryos_ffi_write_i32, i32, 4);
access!(kryos_ffi_read_i64, kryos_ffi_write_i64, i64, 8);

#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_alloc_bytes(n: i64) -> i64 {
    if n <= 0 { return 0 }
    let m = mem();
    if m.fail_from > 0 {
        if m.fail_from == 1 { return 0 }
        m.fail_from -= 1;
    }
    if m.fail_share > 0 && next(&mut m.random) % 1_000_000 < m.fail_share { return 0 }
    m.alloc(n as usize)
}
#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_free_bytes(p: i64, n: i64) {
    if p == 0 || n <= 0 { return }
    mem().free(p, n as usize)
}
#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_mem_copy(to: i64, from: i64, n: i64) -> i64 {
    if n <= 0 { return 0 }
    let m = mem();
    m.work += n as u64 / 8;
    m.range(from, n as usize, "read");
    m.range(to, n as usize, "write");
    std::ptr::copy(from as *const u8, to as *mut u8, n as usize);
    n
}
#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_mem_zero(p: i64, n: i64) -> i64 {
    if n <= 0 { return 0 }
    mem().range(p, n as usize, "write");
    std::ptr::write_bytes(p as *mut u8, 0, n as usize);
    n
}
#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_inet_sum(p: i64, n: i64, start: i64) -> i64 {
    let mut s = start as u64;
    if n > 0 {
        mem().range(p, n as usize, "read");
        s += sum(std::slice::from_raw_parts(p as *const u8, n as usize)) as u64;
    }
    while s >> 16 != 0 { s = (s & 65535) + (s >> 16) }
    s as i64
}
#[no_mangle]
pub unsafe extern "C-unwind" fn kryos_random_bytes(p: i64, n: i64) -> i64 {
    mem().range(p, n as usize, "write");
    for i in 0..n {
        *((p + i) as *mut u8) = (next(&mut mem().random) >> 32) as u8;
    }
    0
}
#[no_mangle]
pub extern "C-unwind" fn kryos_overflow_panic(op: i64, _bits: i64, _unsigned: i64) -> ! { panic!("integer overflow (operation {op})") }
#[no_mangle]
pub extern "C-unwind" fn kryos_check_sdiv_i64(a: i64, b: i64, _bits: i64) {
    if b == 0 || (b == -1 && a == i64::MIN) { panic!("division {a} / {b}") }
}

// The internet checksum without the last inversion.
pub fn sum(b: &[u8]) -> u32 {
    let mut s = 0u64;
    let mut w = b.chunks_exact(4);
    for x in &mut w { s += u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as u64 }
    let mut last = [0u8; 4];
    last[..w.remainder().len()].copy_from_slice(w.remainder());
    s += u32::from_be_bytes(last) as u64;
    while s >> 16 != 0 { s = (s & 65535) + (s >> 16) }
    s as u32
}
