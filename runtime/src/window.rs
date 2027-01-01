// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! One real window for a program that draws itself. It lives on a thread of its
//! own that does nothing but Windows' message loop, so the program may think or
//! wait without Windows calling the window hung. What happens in it is queued.
//! Windows only; elsewhere opening gives 0.
//!
//! An event is six i64: kind, a, b, c, d, milliseconds. Places are in screen
//! pixels from the corner of the inside. Marks (`m`): 1 left button held,
//! 2 right button held, 4 Shift, 8 Ctrl, 16 Alt.
//!
//!    1 pointer moved   x y m          2 button down    x y which m (0 left 1 right 2 middle)
//!    3 button up       x y which m    4 wheel          x y turn m (120 a notch, away is positive)
//!    5 pointer left                   6 key down       code repeated m
//!    7 key up          code 0 m       8 letter         code point repeated
//!    9 size            w h how (0 as it is, 1 minimized, 2 maximized)
//!   10 display scale   dots per inch  11 keyboard      1 came, 0 went
//!   12 close was asked for            13 files dropped (kryos_win_text gives the paths, one a line)
//!   14 pushed          a b c          15 needs drawing
//!   16 a setting of Windows changed   17 the press was taken away (another window came)
//!   18 its place changed

/// Opens the window, not shown yet, for an inside of `w` x `h` at 96 dots per
/// inch; `min_w` x `min_h` is the smallest. HWND, or 0. One per program.
#[no_mangle]
pub unsafe extern "C" fn kryos_win_open(title: i64, len: i64, w: i64, h: i64, min_w: i64, min_h: i64) -> i64 {
    if !(1..=1024).contains(&len) || title == 0 {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(title as *const u8, len as usize);
    let Ok(title) = std::str::from_utf8(bytes) else { return 0 };
    imp::open(title, [w as i32, h as i32, min_w as i32, min_h as i32])
}

/// 1: `out` holds the next event. 0: nothing within `ms` milliseconds.
/// -1: the window is gone and every event was read.
#[no_mangle]
pub unsafe extern "C" fn kryos_win_next(out: i64, ms: i64) -> i64 {
    match imp::next(ms.max(0) as u64) {
        Ok(Some(e)) if out != 0 => {
            (out as *mut [i64; 6]).write_unaligned(e);
            1
        }
        Ok(_) => 0,
        Err(()) => -1,
    }
}

/// An event of the program's own, from any thread: it wakes `kryos_win_next`.
#[no_mangle]
pub extern "C" fn kryos_win_push(a: i64, b: i64, c: i64) -> i64 {
    imp::push([14, a, b, c, 0, 0]);
    1
}

/// The pointer's shape over the inside: 0 arrow, 1 hand, 2 text, 3 crossed out.
#[no_mangle]
pub extern "C" fn kryos_win_cursor(kind: i64) -> i64 {
    imp::cursor(kind);
    1
}

/// Where the caret stands, in screen pixels of the inside: an input method and a
/// magnifier look there. `h` 0: nowhere.
#[no_mangle]
pub extern "C" fn kryos_win_caret(x: i64, y: i64, h: i64) -> i64 {
    imp::caret(x as i32, y as i32, h as i32);
    1
}

/// The program has drawn: from now on the inside is its own to fill.
#[no_mangle]
pub extern "C" fn kryos_win_drawn() -> i64 {
    imp::drawn();
    1
}

/// The text of the last dropped files goes to `out`; its length, or how much
/// room it needs when `room` is too small.
#[no_mangle]
pub unsafe extern "C" fn kryos_win_text(out: i64, room: i64) -> i64 {
    let text = imp::text();
    if out != 0 && text.len() as i64 <= room {
        std::ptr::copy_nonoverlapping(text.as_ptr(), out as *mut u8, text.len());
    }
    text.len() as i64
}

/// Closes the window and waits until it is gone.
#[no_mangle]
pub extern "C" fn kryos_win_close() -> i64 {
    imp::close();
    1
}

/// 1: the `n` bytes at `a` and at `b` are the same.
#[no_mangle]
pub unsafe extern "C" fn kryos_win_same(a: i64, b: i64, n: i64) -> i64 {
    if a == b || n <= 0 {
        return 1;
    }
    if a == 0 || b == 0 {
        return 0;
    }
    let at = |p: i64| std::slice::from_raw_parts(p as *const u8, n as usize);
    (at(a) == at(b)) as i64
}

/// Calls `f` with `argc` (0..=12) numbers. Each of the first four goes into the
/// whole-number register and the float register of its place, as Windows wants it
/// for functions without a prototype, so a float argument is just its bits.
#[no_mangle]
pub unsafe extern "C" fn kryos_win_call(f: i64, argv: i64, argc: i64) -> i64 {
    if f == 0 || !(0..=12).contains(&argc) || (argc > 0 && argv == 0) {
        return -1;
    }
    let mut a = [0i64; 12];
    for (i, slot) in a.iter_mut().enumerate().take(argc as usize) {
        *slot = (argv as *const i64).add(i).read_unaligned();
    }
    let f: unsafe extern "C" fn(f64, ...) -> i64 = std::mem::transmute(f);
    let x = |i: usize| f64::from_bits(a[i] as u64);
    if argc <= 4 {
        return f(x(0), x(1), x(2), x(3));
    }
    f(x(0), x(1), x(2), x(3), a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11])
}

#[cfg(not(windows))]
mod imp {
    pub fn open(_: &str, _: [i32; 4]) -> i64 {
        0
    }
    pub fn next(_: u64) -> Result<Option<[i64; 6]>, ()> {
        Err(())
    }
    pub fn push(_: [i64; 6]) {}
    pub fn cursor(_: i64) {}
    pub fn caret(_: i32, _: i32, _: i32) {}
    pub fn drawn() {}
    pub fn text() -> Vec<u8> {
        Vec::new()
    }
    pub fn close() {}
}

#[cfg(windows)]
mod imp {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering::SeqCst};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    type Handle = *mut c_void;
    type WndProc = unsafe extern "system" fn(Handle, u32, usize, isize) -> isize;

    #[repr(C)]
    struct WndClass {
        size: u32,
        style: u32,
        proc_: WndProc,
        class_extra: i32,
        window_extra: i32,
        instance: Handle,
        icon: Handle,
        cursor: Handle,
        background: Handle,
        menu: *const u16,
        class_name: *const u16,
        small_icon: Handle,
    }
    #[repr(C)]
    struct Msg {
        hwnd: Handle,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        point: [i32; 2],
        private: u32,
    }
    #[repr(C)]
    struct Paint {
        dc: Handle,
        erase: i32,
        rect: [i32; 4],
        rest: [i32; 10],
    }
    #[repr(C)]
    struct Track {
        size: u32,
        flags: u32,
        hwnd: Handle,
        time: u32,
    }
    #[repr(C)]
    struct Monitor {
        size: u32,
        all: [i32; 4],
        work: [i32; 4],
        flags: u32,
    }
    #[repr(C)]
    struct Composition {
        style: u32,
        point: [i32; 2],
        area: [i32; 4],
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
            parent: Handle,
            menu: Handle,
            instance: Handle,
            param: Handle,
        ) -> Handle;
        fn DestroyWindow(w: Handle) -> i32;
        fn DefWindowProcW(w: Handle, m: u32, wp: usize, lp: isize) -> isize;
        fn GetMessageW(msg: *mut Msg, w: Handle, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostMessageW(w: Handle, m: u32, wp: usize, lp: isize) -> i32;
        fn PostQuitMessage(code: i32);
        fn GetMessageTime() -> i32;
        fn GetKeyState(code: i32) -> i16;
        fn SetCapture(w: Handle) -> Handle;
        fn ReleaseCapture() -> i32;
        fn TrackMouseEvent(t: *mut Track) -> i32;
        fn ScreenToClient(w: Handle, p: *mut [i32; 2]) -> i32;
        fn BeginPaint(w: Handle, p: *mut Paint) -> Handle;
        fn EndPaint(w: Handle, p: *const Paint) -> i32;
        fn LoadCursorW(instance: Handle, name: usize) -> Handle;
        fn LoadImageW(instance: Handle, name: usize, kind: u32, w: i32, h: i32, flags: u32) -> Handle;
        fn SetCursor(c: Handle) -> Handle;
        fn SetWindowPos(w: Handle, after: Handle, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
        fn GetWindowRect(w: Handle, r: *mut [i32; 4]) -> i32;
        fn AdjustWindowRectExForDpi(r: *mut [i32; 4], style: u32, menu: i32, ex: u32, dpi: u32) -> i32;
        fn GetDpiForWindow(w: Handle) -> u32;
        fn GetSystemMetrics(which: i32) -> i32;
        fn MonitorFromWindow(w: Handle, or: u32) -> Handle;
        fn GetMonitorInfoW(m: Handle, i: *mut Monitor) -> i32;
        fn SetThreadDpiAwarenessContext(c: Handle) -> Handle;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
        fn GetProcAddress(dll: Handle, name: *const u8) -> usize;
    }

    /// A function of a part of Windows that programs are not linked with. Every use
    /// says what it is; without it (never seen) the caller goes on without.
    unsafe fn find(dll: &str, name: &'static [u8]) -> usize {
        let h = LoadLibraryExW(wide(dll).as_ptr(), null_mut(), 0x800);
        if h.is_null() { 0 } else { GetProcAddress(h, name.as_ptr()) }
    }
    type One = unsafe extern "system" fn(Handle) -> Handle;
    type Two = unsafe extern "system" fn(Handle, *const c_void) -> i32;
    type Query = unsafe extern "system" fn(Handle, u32, *mut u16, u32) -> u32;
    macro_rules! call {
        ($dll:literal, $name:literal, $kind:ty) => {
            match find($dll, $name) {
                0 => None,
                f => Some(std::mem::transmute::<usize, $kind>(f)),
            }
        };
    }

    const STYLE: u32 = 0x00CF_0000; // WS_OVERLAPPEDWINDOW
    const DARK: u32 = 0x000D_0D0D;
    const CARET: u32 = 0x8001; // WM_APP + 1: x and y in lparam
    const SHAPE: u32 = 0x8002; // the pointer's shape changed
    const END: u32 = 0x8003;
    const ROOM: usize = 1024;

    static QUEUE: Mutex<VecDeque<[i64; 6]>> = Mutex::new(VecDeque::new());
    static MORE: Condvar = Condvar::new();
    static TEXT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    static WINDOW: AtomicI64 = AtomicI64::new(0);
    static GONE: AtomicBool = AtomicBool::new(false);
    static DRAWN: AtomicBool = AtomicBool::new(false);
    static OVER: AtomicBool = AtomicBool::new(false);
    static POINTER: AtomicI32 = AtomicI32::new(0);
    static HALF: AtomicI32 = AtomicI32::new(0);
    static MIN_W: AtomicI32 = AtomicI32::new(0);
    static MIN_H: AtomicI32 = AtomicI32::new(0);

    pub fn push(e: [i64; 6]) {
        let mut q = QUEUE.lock().unwrap();
        // Many moves, sizes or requests to draw in a row are one. So are turns of the wheel, which
        // add up: a touchpad says hundreds a second. Whole notches glide and stay apart from the rest.
        if let Some(last) = q.back_mut().filter(|last| last[0] == e[0]) {
            let turned = last[3];
            let same = match e[0] {
                1 | 9 | 15 | 18 => true,
                4 => last[4] == e[4] && (turned % 120 == 0) == (e[3] % 120 == 0),
                _ => false,
            };
            if same {
                *last = e;
                if e[0] == 4 {
                    last[3] += turned;
                }
                return;
            }
        }
        if q.len() == ROOM {
            q.pop_front();
        }
        q.push_back(e);
        MORE.notify_all();
    }

    pub fn next(ms: u64) -> Result<Option<[i64; 6]>, ()> {
        let mut q = QUEUE.lock().unwrap();
        if q.is_empty() && ms > 0 && !GONE.load(SeqCst) {
            q = MORE.wait_timeout_while(q, Duration::from_millis(ms), |q| q.is_empty() && !GONE.load(SeqCst)).unwrap().0;
        }
        match q.pop_front() {
            None if GONE.load(SeqCst) => Err(()),
            e => Ok(e),
        }
    }

    pub fn text() -> Vec<u8> {
        TEXT.lock().unwrap().clone()
    }

    fn post(m: u32, wp: usize, lp: isize) {
        let w = WINDOW.load(SeqCst);
        if w != 0 {
            unsafe { PostMessageW(w as Handle, m, wp, lp) };
        }
    }

    pub fn cursor(kind: i64) {
        if POINTER.swap(kind as i32, SeqCst) != kind as i32 {
            post(SHAPE, 0, 0);
        }
    }

    pub fn caret(x: i32, y: i32, h: i32) {
        post(CARET, h as usize, (x as u16 as isize) | ((y as u16 as isize) << 16));
    }

    pub fn drawn() {
        DRAWN.store(true, SeqCst);
    }

    pub fn close() {
        post(END, 0, 0);
        for _ in 0..200 {
            if GONE.load(SeqCst) || WINDOW.load(SeqCst) == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn at(lp: isize) -> [i32; 2] {
        [lp as i16 as i32, (lp >> 16) as i16 as i32]
    }

    unsafe fn marks() -> i64 {
        let down = |code: i32| (GetKeyState(code) < 0) as i64;
        down(0x01) | down(0x02) << 1 | down(0x10) << 2 | down(0x11) << 3 | down(0x12) << 4
    }

    unsafe fn shape() {
        const NAMES: [usize; 4] = [32512, 32649, 32513, 32648];
        let kind = POINTER.load(SeqCst).clamp(0, 3) as usize;
        SetCursor(LoadCursorW(null_mut(), NAMES[kind]));
    }

    unsafe extern "system" fn proc_(w: Handle, m: u32, wp: usize, lp: isize) -> isize {
        let time = GetMessageTime() as i64;
        let [x, y] = at(lp);
        let say = |kind: i64, a: i64, b: i64, c: i64, d: i64| push([kind, a, b, c, d, time]);
        match m {
            // move
            0x0200 => {
                if !OVER.swap(true, SeqCst) {
                    TrackMouseEvent(&mut Track { size: std::mem::size_of::<Track>() as u32, flags: 2, hwnd: w, time: 0 });
                }
                say(1, x as i64, y as i64, marks(), 0);
            }
            0x02A3 => {
                OVER.store(false, SeqCst);
                say(5, 0, 0, 0, 0);
            }
            // left, right, middle: down 1, up 2, twice 3 (no CS_DBLCLKS, so never)
            0x0201 | 0x0204 | 0x0207 => {
                SetCapture(w);
                say(2, x as i64, y as i64, ((m - 0x0201) / 3) as i64, marks());
            }
            0x0202 | 0x0205 | 0x0208 => {
                say(3, x as i64, y as i64, ((m - 0x0202) / 3) as i64, marks());
                if marks() & 3 == 0 {
                    ReleaseCapture();
                }
            }
            0x0215 if lp != 0 && lp != w as isize => say(17, 0, 0, 0, 0),
            0x020A => {
                let mut p = [x, y];
                ScreenToClient(w, &mut p);
                say(4, p[0] as i64, p[1] as i64, (wp >> 16) as i16 as i64, marks());
            }
            // keys; with Alt Windows gets them too, except F10, which would open a menu that is not there
            0x0100 | 0x0104 => {
                say(6, wp as i64, (lp >> 30 & 1) as i64, marks(), 0);
                if m == 0x0104 && wp != 0x79 {
                    return DefWindowProcW(w, m, wp, lp);
                }
            }
            0x0101 | 0x0105 => {
                say(7, wp as i64, 0, marks(), 0);
                if m == 0x0105 {
                    return DefWindowProcW(w, m, wp, lp);
                }
            }
            0x0102 => {
                let c = wp as i32 & 0xFFFF;
                if (0xD800..0xDC00).contains(&c) {
                    HALF.store(c, SeqCst);
                } else {
                    let high = HALF.swap(0, SeqCst);
                    let low = (0xDC00..0xE000).contains(&c);
                    if high != 0 && low {
                        say(8, (0x10000 + ((high - 0xD800) << 10) + (c - 0xDC00)) as i64, (lp >> 30 & 1) as i64, 0, 0);
                    } else if !low {
                        say(8, c as i64, (lp >> 30 & 1) as i64, 0, 0);
                    }
                }
            }
            0x0003 => say(18, 0, 0, 0, 0),
            0x0005 => say(9, (lp & 0xFFFF) as i64, (lp >> 16 & 0xFFFF) as i64, wp as i64, 0),
            0x02E0 => {
                let r = *(lp as *const [i32; 4]);
                say(10, (wp & 0xFFFF) as i64, 0, 0, 0);
                SetWindowPos(w, null_mut(), r[0], r[1], r[2] - r[0], r[3] - r[1], 0x0014);
            }
            0x0024 => {
                let mut r = [0, 0, MIN_W.load(SeqCst), MIN_H.load(SeqCst)];
                let dpi = match GetDpiForWindow(w) {
                    0 => 96,
                    d => d,
                };
                r[2] = r[2] * dpi as i32 / 96;
                r[3] = r[3] * dpi as i32 / 96;
                AdjustWindowRectExForDpi(&mut r, STYLE, 0, 0, dpi);
                // MINMAXINFO: reserved, max size, max place, min track, max track
                // no larger than the display has room for
                let mut on: Monitor = std::mem::zeroed();
                on.size = std::mem::size_of::<Monitor>() as u32;
                if GetMonitorInfoW(MonitorFromWindow(w, 2), &mut on) == 0 {
                    on.work = [0, 0, i32::MAX, i32::MAX];
                }
                let info = lp as *mut [i32; 10];
                (*info)[6] = (r[2] - r[0]).min(on.work[2] - on.work[0]);
                (*info)[7] = (r[3] - r[1]).min(on.work[3] - on.work[1]);
            }
            0x0007 => say(11, 1, 0, 0, 0),
            0x0008 => say(11, 0, 0, 0, 0),
            0x0010 => say(12, 0, 0, 0, 0),
            0x0233 => {
                let drop = wp as Handle;
                let mut all = String::new();
                if let Some(ask) = call!("shell32.dll", b"DragQueryFileW\0", Query) {
                    for i in 0..ask(drop, u32::MAX, null_mut(), 0) {
                        let n = ask(drop, i, null_mut(), 0);
                        let mut path = vec![0u16; n as usize + 1];
                        ask(drop, i, path.as_mut_ptr(), n + 1);
                        all.push_str(&String::from_utf16_lossy(&path[..n as usize]));
                        all.push('\n');
                    }
                }
                if let Some(end) = call!("shell32.dll", b"DragFinish\0", One) {
                    end(drop);
                }
                *TEXT.lock().unwrap() = all.into_bytes();
                say(13, 0, 0, 0, 0);
            }
            0x000F => {
                let mut p: Paint = std::mem::zeroed();
                BeginPaint(w, &mut p);
                EndPaint(w, &p);
                say(15, 0, 0, 0, 0);
            }
            // Until the program has drawn, Windows fills the inside with the dark brush.
            0x0014 if DRAWN.load(SeqCst) => return 1,
            0x0020 if lp & 0xFFFF == 1 => {
                shape();
                return 1;
            }
            0x001A | 0x031A | 0x007E => {
                say(16, 0, 0, 0, 0);
                return DefWindowProcW(w, m, wp, lp);
            }
            // Alt alone would go to a menu that is not there; Alt and Space is the window's own.
            0x0112 if wp & 0xFFF0 == 0xF100 && lp == 0 => {}
            CARET => {
                let form = Composition { style: 2, point: [x, y], area: [0; 4] };
                if let (Some(get), Some(set), Some(give)) = (
                    call!("imm32.dll", b"ImmGetContext\0", One),
                    call!("imm32.dll", b"ImmSetCompositionWindow\0", Two),
                    call!("imm32.dll", b"ImmReleaseContext\0", Two),
                ) {
                    let c = get(w);
                    if !c.is_null() {
                        set(c, &form as *const Composition as *const c_void);
                        give(w, c);
                    }
                }
            }
            SHAPE if OVER.load(SeqCst) => shape(),
            END => {
                DestroyWindow(w);
            }
            0x0002 => {
                WINDOW.store(0, SeqCst);
                PostQuitMessage(0);
            }
            _ => return DefWindowProcW(w, m, wp, lp),
        }
        0
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    unsafe fn make(title: &str, size: [i32; 4]) -> Handle {
        SetThreadDpiAwarenessContext(-4isize as Handle); // per monitor, version 2
        let instance = GetModuleHandleW(null());
        let class = wide("knet-window");
        let icon = |metric: i32| LoadImageW(instance, 1, 1, GetSystemMetrics(metric), GetSystemMetrics(metric), 0x8000);
        let wc = WndClass {
            size: std::mem::size_of::<WndClass>() as u32,
            style: 0,
            proc_,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: icon(11),
            cursor: LoadCursorW(null_mut(), 32512),
            background: call!("gdi32.dll", b"CreateSolidBrush\0", One).map_or(null_mut(), |make| make(DARK as usize as Handle)),
            menu: null(),
            class_name: class.as_ptr(),
            small_icon: icon(49),
        };
        RegisterClassExW(&wc);
        MIN_W.store(size[2], SeqCst);
        MIN_H.store(size[3], SeqCst);
        let title = wide(title);
        const HERE: i32 = i32::MIN; // CW_USEDEFAULT
        let w = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            STYLE,
            HERE,
            0,
            HERE,
            0,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if w.is_null() {
            return w;
        }
        // As large as asked for on the display it is on, no larger than that has room for, in the middle.
        let dpi = GetDpiForWindow(w).max(96);
        let mut r = [0, 0, size[0] * dpi as i32 / 96, size[1] * dpi as i32 / 96];
        AdjustWindowRectExForDpi(&mut r, STYLE, 0, 0, dpi);
        let (mut cx, mut cy) = (r[2] - r[0], r[3] - r[1]);
        let mut info: Monitor = std::mem::zeroed();
        info.size = std::mem::size_of::<Monitor>() as u32;
        let mut place = [0; 4];
        GetWindowRect(w, &mut place);
        let (mut px, mut py) = (place[0], place[1]);
        if GetMonitorInfoW(MonitorFromWindow(w, 2), &mut info) != 0 {
            let [left, top, right, bottom] = info.work;
            cx = cx.min(right - left);
            cy = cy.min(bottom - top);
            px = left + (right - left - cx) / 2;
            py = top + (bottom - top - cy) / 2;
        }
        SetWindowPos(w, null_mut(), px, py, cx, cy, 0x0014); // no order, no activation
        if let Some(accept) = call!("shell32.dll", b"DragAcceptFiles\0", Two) {
            accept(w, 1usize as *const c_void);
        }
        w
    }

    pub fn open(title: &str, size: [i32; 4]) -> i64 {
        static ONCE: AtomicBool = AtomicBool::new(false);
        if ONCE.swap(true, SeqCst) {
            return 0;
        }
        let title = title.to_string();
        let (tell, hear) = std::sync::mpsc::channel();
        std::thread::spawn(move || unsafe {
            let w = make(&title, size);
            WINDOW.store(w as i64, SeqCst);
            let _ = tell.send(w as i64);
            if !w.is_null() {
                let mut msg: Msg = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            GONE.store(true, SeqCst);
            let _q = QUEUE.lock().unwrap();
            MORE.notify_all();
        });
        hear.recv().unwrap_or(0)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::imp::{next, push};

    #[test]
    fn what_waits_is_put_together() {
        let mut said = Vec::new();
        let mut all = |events: &[[i64; 6]]| {
            events.iter().for_each(|e| push(*e));
            said.clear();
            while let Ok(Some(e)) = next(0) {
                said.push(e);
            }
            said.clone()
        };
        // moves, sizes, requests to draw and places: the last one
        for kind in [1, 9, 15, 18] {
            assert_eq!(all(&[[kind, 1, 2, 0, 0, 5], [kind, 3, 4, 0, 0, 6], [kind, 5, 6, 0, 0, 7]]), [[kind, 5, 6, 0, 0, 7]]);
        }
        // a touchpad's turns add up, at the last place
        assert_eq!(all(&[[4, 10, 10, -3, 0, 1], [4, 10, 11, -5, 0, 2], [4, 12, 11, 2, 0, 3]]), [[4, 12, 11, -6, 0, 3]]);
        assert_eq!(all(&[[4, 1, 1, 120, 0, 1], [4, 1, 1, 120, 0, 2]]), [[4, 1, 1, 240, 0, 2]]);
        // not with other keys held, nor whole notches with parts of one, nor across anything else
        let apart: &[[i64; 6]] = &[[4, 1, 1, 7, 0, 1], [4, 1, 1, 7, 8, 2], [4, 1, 1, 120, 8, 3], [1, 2, 2, 0, 0, 4], [4, 1, 1, 120, 8, 5], [2, 1, 1, 0, 1, 6], [2, 1, 1, 0, 1, 7]];
        assert_eq!(all(apart), apart);
    }
}
