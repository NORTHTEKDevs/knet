// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! A hidden top-level window that collects the messages a background program
//! cares about: its own (tray icon), commands, sleep and shutdown. Windows
//! only; elsewhere both calls say -1.

/// Open a hidden window owned by the calling thread. The `len` bytes at
/// `title` become its title; its class is "kryos-msgwin". HWND or -1.
#[no_mangle]
pub unsafe extern "C" fn kryos_msgwin_open(title: i64, len: i64) -> i64 {
    if !(0..=1024).contains(&len) || (len > 0 && title == 0) {
        return -1;
    }
    let bytes: &[u8] = if len == 0 { &[] } else { std::slice::from_raw_parts(title as *const u8, len as usize) };
    let Ok(title) = std::str::from_utf8(bytes) else { return -1 };
    imp::open(title)
}

/// 1: `out` holds message, wparam, lparam (three i64). 0: nothing within `ms`
/// milliseconds (0: just look). -1: the window is closed, or belongs to
/// another thread.
#[no_mangle]
pub unsafe extern "C" fn kryos_msgwin_next(hwnd: i64, out: i64, ms: i64) -> i64 {
    if out == 0 {
        return -1;
    }
    match imp::next(hwnd, ms.max(0) as u64) {
        Ok(Some(m)) => {
            (out as *mut [i64; 3]).write_unaligned(m);
            1
        }
        Ok(None) => 0,
        Err(()) => -1,
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn open(_: &str) -> i64 {
        -1
    }
    pub fn next(_: i64, _: u64) -> Result<Option<[i64; 3]>, ()> {
        Err(())
    }
}

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::time::{Duration, Instant};

    type Hwnd = *mut c_void;
    type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

    #[repr(C)]
    struct WndClass {
        size: u32,
        style: u32,
        proc_: WndProc,
        class_extra: i32,
        window_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu: *const u16,
        class_name: *const u16,
        small_icon: *mut c_void,
    }
    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        point: [i32; 2],
        private: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(class: *const WndClass) -> u16;
        fn CreateWindowExW(
            ex: u32,
            class: *const u16,
            title: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: Hwnd,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(w: Hwnd, m: u32, wp: usize, lp: isize) -> isize;
        fn PeekMessageW(msg: *mut Msg, w: Hwnd, min: u32, max: u32, remove: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn MsgWaitForMultipleObjects(n: u32, handles: *const *mut c_void, all: i32, ms: u32, mask: u32) -> u32;
        fn GetWindowThreadProcessId(w: Hwnd, process: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn GetCurrentThreadId() -> u32;
    }

    const WM_COMMAND: u32 = 0x0111;
    const WM_QUERYENDSESSION: u32 = 0x0011;
    const WM_ENDSESSION: u32 = 0x0016;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const WM_POWERBROADCAST: u32 = 0x0218;
    const WM_APP: u32 = 0x8000;
    const ROOM: usize = 256;

    thread_local! {
        /// (window, message, wparam, lparam) for this thread's windows.
        static QUEUE: RefCell<VecDeque<(i64, [i64; 3])>> = const { RefCell::new(VecDeque::new()) };
    }

    unsafe extern "system" fn proc_(w: Hwnd, m: u32, wp: usize, lp: isize) -> isize {
        let wanted = matches!(
            m,
            WM_COMMAND | WM_QUERYENDSESSION | WM_ENDSESSION | WM_SETTINGCHANGE | WM_POWERBROADCAST | WM_APP..=0xBFFF
        );
        if !wanted {
            return DefWindowProcW(w, m, wp, lp);
        }
        let _ = QUEUE.try_with(|q| {
            let mut q = q.borrow_mut();
            // Full: forget the oldest.
            if q.len() == ROOM {
                q.pop_front();
            }
            q.push_back((w as i64, [m as i64, wp as i64, lp as i64]));
        });
        // TRUE: yes, the session may end, and the power change is fine.
        matches!(m, WM_QUERYENDSESSION | WM_POWERBROADCAST) as isize
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub unsafe fn open(title: &str) -> i64 {
        let class = wide("kryos-msgwin");
        let instance = GetModuleHandleW(std::ptr::null());
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            let wc = WndClass {
                size: std::mem::size_of::<WndClass>() as u32,
                style: 0,
                proc_,
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: std::ptr::null_mut(),
                cursor: std::ptr::null_mut(),
                background: std::ptr::null_mut(),
                menu: std::ptr::null(),
                class_name: class.as_ptr(),
                small_icon: std::ptr::null_mut(),
            };
            RegisterClassExW(&wc);
        });
        let title = wide(title);
        // No WS_VISIBLE and never shown. Top-level (not message-only), so
        // broadcasts such as shutdown and sleep arrive.
        let w = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if w.is_null() {
            -1
        } else {
            w as i64
        }
    }

    pub unsafe fn next(hwnd: i64, ms: u64) -> Result<Option<[i64; 3]>, ()> {
        let w = hwnd as Hwnd;
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            // Messages sent by other programs run `proc_` inside this call.
            let mut msg: Msg = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 1) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let got = QUEUE.with(|q| {
                let mut q = q.borrow_mut();
                let at = q.iter().position(|(h, _)| *h == hwnd)?;
                q.remove(at).map(|(_, m)| m)
            });
            if got.is_some() {
                return Ok(got);
            }
            // 0 for a window that is gone.
            if GetWindowThreadProcessId(w, std::ptr::null_mut()) != GetCurrentThreadId() {
                return Err(());
            }
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
            if left == 0 {
                return Ok(None);
            }
            // QS_ALLINPUT: posted or sent messages end the wait at once.
            MsgWaitForMultipleObjects(0, std::ptr::null(), 0, left.min(1000) as u32, 0x04FF);
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[link(name = "user32")]
    extern "system" {
        fn PostMessageW(w: isize, m: u32, wp: usize, lp: isize) -> i32;
        fn SendMessageW(w: isize, m: u32, wp: usize, lp: isize) -> isize;
        fn IsWindowVisible(w: isize) -> i32;
    }

    fn open() -> i64 {
        unsafe { kryos_msgwin_open(b"knet test".as_ptr() as i64, 9) }
    }
    fn next(w: i64, ms: i64) -> (i64, [i64; 3]) {
        let mut out = [0i64; 3];
        let r = unsafe { kryos_msgwin_next(w, out.as_mut_ptr() as i64, ms) };
        (r, out)
    }

    #[test]
    fn hidden_window_queues_what_it_should() {
        let w = open();
        assert!(w > 0);
        assert_eq!(unsafe { IsWindowVisible(w as isize) }, 0);
        while next(w, 0).0 == 1 {}
        unsafe {
            PostMessageW(w as isize, 0x0400, 1, 1); // WM_USER: not collected
            PostMessageW(w as isize, 0x8001, 7, 8);
            PostMessageW(w as isize, 0x0111, 9, 0);
        }
        assert_eq!(next(w, 1000), (1, [0x8001, 7, 8]));
        assert_eq!(next(w, 1000), (1, [0x0111, 9, 0]));
        let start = std::time::Instant::now();
        assert_eq!(next(w, 120).0, 0);
        assert!(start.elapsed().as_millis() >= 110 && start.elapsed().as_millis() < 600);
        // A message sent from another thread is answered during the wait.
        let handle = w as isize;
        let sender = std::thread::spawn(move || unsafe { SendMessageW(handle, 0x0011, 0, 5) });
        assert_eq!(next(w, 2000), (1, [0x0011, 0, 5]));
        assert_eq!(sender.join().unwrap(), 1);
        assert_eq!(std::thread::spawn(move || next(w, 0).0).join().unwrap(), -1);
        unsafe { PostMessageW(handle, 0x0010, 0, 0) }; // WM_CLOSE
        assert_eq!(next(w, 1000).0, -1);
    }
}
