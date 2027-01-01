// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! Being a Windows service. A Kryos program cannot hand Windows a callback, so
//! the callbacks live here. Windows only; elsewhere every call says "no".
//!
//! `begin` says whether the service manager started this process. After 1 the
//! program reads its start arguments, reports RUNNING, asks `control` now and
//! then, and reports STOPPED. It may go on living after that.

/// 1: the service manager started us and the service is in START_PENDING.
/// 0: it did not (run from a command line). -1: bad name or called twice.
#[no_mangle]
pub unsafe extern "C" fn kryos_service_begin(name: i64, len: i64) -> i64 {
    if name == 0 || !(1..=256).contains(&len) {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(name as *const u8, len as usize);
    let Ok(name) = std::str::from_utf8(bytes) else { return -1 };
    imp::begin(name)
}

/// Start argument i (0 is the service's name) as UTF-8 at `out`. Its length, or
/// -1 when there is none or `room` is too small.
#[no_mangle]
pub unsafe extern "C" fn kryos_service_arg(i: i64, out: i64, room: i64) -> i64 {
    let Some(a) = imp::arg(i) else { return -1 };
    if out == 0 || room < 0 || a.len() as u64 > room as u64 {
        return -1;
    }
    std::ptr::copy_nonoverlapping(a.as_ptr(), out as *mut u8, a.len());
    a.len() as i64
}

/// state: 1 stopped, 3 stop pending, 4 running (stop and shutdown accepted).
/// `code` is the exit code told with "stopped". 1 done, 0 not.
#[no_mangle]
pub extern "C" fn kryos_service_status(state: i64, code: i64) -> i64 {
    imp::status(state, code)
}

/// 0 nothing, 1 stop asked, 5 Windows shuts down. Stays once set.
#[no_mangle]
pub extern "C" fn kryos_service_control() -> i64 {
    imp::control()
}

#[cfg(not(windows))]
mod imp {
    pub fn begin(_: &str) -> i64 {
        0
    }
    pub fn arg(_: i64) -> Option<String> {
        None
    }
    pub fn status(_: i64, _: i64) -> i64 {
        0
    }
    pub fn control() -> i64 {
        0
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::mpsc::{channel, Sender};
    use std::sync::{Condvar, Mutex};

    #[repr(C)]
    struct Status {
        kind: u32,
        state: u32,
        accepted: u32,
        exit: u32,
        specific: u32,
        checkpoint: u32,
        wait_hint: u32,
    }
    #[repr(C)]
    struct Entry {
        name: *const u16,
        main: Option<unsafe extern "system" fn(u32, *const *const u16)>,
    }
    type Handler = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(table: *const Entry) -> i32;
        fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: Handler, context: *mut c_void) -> isize;
        fn SetServiceStatus(handle: isize, status: *const Status) -> i32;
    }

    static ONCE: AtomicBool = AtomicBool::new(false);
    static HANDLE: AtomicIsize = AtomicIsize::new(0);
    static STATE: AtomicU32 = AtomicU32::new(0);
    static ASKED: AtomicU32 = AtomicU32::new(0);
    static NAME: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    static ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static STARTED: Mutex<Option<Sender<bool>>> = Mutex::new(None);
    static OVER: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    fn say(state: u32, exit: u32) -> bool {
        let handle = HANDLE.load(Ordering::SeqCst);
        if handle == 0 {
            return false;
        }
        let pending = state == 2 || state == 3;
        let s = Status {
            kind: 0x10,
            state,
            // STOP and SHUTDOWN, only while running
            accepted: if state == 4 { 1 | 4 } else { 0 },
            exit,
            specific: 0,
            checkpoint: u32::from(pending),
            wait_hint: if pending { 20_000 } else { 0 },
        };
        STATE.store(state, Ordering::SeqCst);
        unsafe { SetServiceStatus(handle, &s) != 0 }
    }

    unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
        match control {
            1 | 5 => {
                ASKED.store(control, Ordering::SeqCst);
                say(3, 0);
                0
            }
            4 => 0,
            _ => 120,
        }
    }

    unsafe extern "system" fn service_main(argc: u32, argv: *const *const u16) {
        let name = NAME.lock().map(|n| n.clone()).unwrap_or_default();
        let handle = RegisterServiceCtrlHandlerExW(name.as_ptr(), handler, std::ptr::null_mut());
        if let Ok(mut args) = ARGS.lock() {
            for i in 0..argc.min(32) as usize {
                let p = *argv.add(i);
                let mut n = 0usize;
                while n < 4096 && !p.is_null() && *p.add(n) != 0 {
                    n += 1;
                }
                args.push(if p.is_null() { String::new() } else { String::from_utf16_lossy(std::slice::from_raw_parts(p, n)) });
            }
        }
        HANDLE.store(handle, Ordering::SeqCst);
        let ok = say(2, 0);
        if let Some(tx) = STARTED.lock().ok().and_then(|mut s| s.take()) {
            let _ = tx.send(ok);
        }
        if !ok {
            return;
        }
        // Windows takes the return of this function as the end of the service
        let (lock, cv) = &OVER;
        if let Ok(mut over) = lock.lock() {
            while !*over {
                match cv.wait(over) {
                    Ok(next) => over = next,
                    Err(_) => return,
                }
            }
        }
    }

    pub fn begin(name: &str) -> i64 {
        if ONCE.swap(true, Ordering::SeqCst) {
            return -1;
        }
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        if let Ok(mut n) = NAME.lock() {
            *n = wide.clone();
        }
        let (tx, rx) = channel();
        if let Ok(mut s) = STARTED.lock() {
            *s = Some(tx);
        }
        std::thread::spawn(move || {
            let table = [Entry { name: wide.as_ptr(), main: Some(service_main) }, Entry { name: std::ptr::null(), main: None }];
            // comes back when the service has stopped, or at once with a
            // failure when the service manager did not start this process
            if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
                if let Some(tx) = STARTED.lock().ok().and_then(|mut s| s.take()) {
                    let _ = tx.send(false);
                }
            }
        });
        match rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(true) => 1,
            _ => 0,
        }
    }

    pub fn arg(i: i64) -> Option<String> {
        ARGS.lock().ok()?.get(usize::try_from(i).ok()?).cloned()
    }

    pub fn status(state: i64, code: i64) -> i64 {
        // after "stopped" nothing more may be said
        if !matches!(state, 1 | 3 | 4) || STATE.load(Ordering::SeqCst) == 1 {
            return 0;
        }
        let done = say(state as u32, code as u32);
        if done && state == 1 {
            let (lock, cv) = &OVER;
            if let Ok(mut over) = lock.lock() {
                *over = true;
                cv.notify_all();
            }
        }
        i64::from(done)
    }

    pub fn control() -> i64 {
        i64::from(ASKED.load(Ordering::SeqCst))
    }
}
