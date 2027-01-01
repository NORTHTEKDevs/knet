// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// What the packet process costs, read from Windows.
use std::os::windows::io::AsRawHandle;
use std::process::Child;

#[repr(C)]
#[derive(Default)]
struct Mem {
    cb: u32,
    faults: u32,
    peak_ws: usize,
    ws: usize,
    q: [usize; 4],
    pagefile: usize,
    peak_pagefile: usize,
    private: usize,
}

#[repr(C)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    tid: u32,
    owner: u32,
    pri: i32,
    delta: i32,
    flags: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn K32GetProcessMemoryInfo(h: isize, m: *mut Mem, cb: u32) -> i32;
    fn GetProcessTimes(h: isize, c: *mut u64, e: *mut u64, k: *mut u64, u: *mut u64) -> i32;
    fn GetProcessHandleCount(h: isize, n: *mut u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
    fn Thread32First(s: isize, e: *mut ThreadEntry) -> i32;
    fn Thread32Next(s: isize, e: *mut ThreadEntry) -> i32;
    fn CloseHandle(h: isize) -> i32;
}

#[derive(Clone, Copy, Debug)]
pub struct Cost {
    pub private: usize,
    pub ws: usize,
    pub handles: u32,
    pub threads: u32,
    pub cpu_ms: u64,
}

pub fn cost(c: &Child) -> Cost {
    let h = c.as_raw_handle() as isize;
    let mut m = Mem::default();
    m.cb = std::mem::size_of::<Mem>() as u32;
    let (mut a, mut b, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
    let mut handles = 0;
    let mut threads = 0;
    unsafe {
        K32GetProcessMemoryInfo(h, &mut m, m.cb);
        GetProcessTimes(h, &mut a, &mut b, &mut k, &mut u);
        GetProcessHandleCount(h, &mut handles);
        let s = CreateToolhelp32Snapshot(4, 0);
        let mut e: ThreadEntry = std::mem::zeroed();
        e.size = std::mem::size_of::<ThreadEntry>() as u32;
        let mut more = Thread32First(s, &mut e);
        while more != 0 {
            if e.owner == c.id() {
                threads += 1;
            }
            more = Thread32Next(s, &mut e);
        }
        CloseHandle(s);
    }
    Cost { private: m.private, ws: m.ws, handles, threads, cpu_ms: (k + u) / 10_000 }
}

impl Cost {
    pub fn show(&self) -> String {
        format!(
            "private {:.1} MB, working set {:.1} MB, handles {}, threads {}, cpu {} ms",
            self.private as f64 / 1048576.0,
            self.ws as f64 / 1048576.0,
            self.handles,
            self.threads,
            self.cpu_ms
        )
    }
}
