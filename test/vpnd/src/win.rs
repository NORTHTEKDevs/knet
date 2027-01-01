// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! What needs Windows itself: waits that are exact to half a millisecond, many datagrams
//! with one call, and a refusal by a closed port that is learned of at once.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Wake;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Media::timeBeginPeriod;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::Threading::*;

/// The calling thread goes before others of this computer when it wants to run.
pub fn on_time() {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };
}

/// Timers of this process are exact to a millisecond instead of 15.
pub fn fine_timers() {
    unsafe { timeBeginPeriod(1) };
}

/// Wakes a thread that waits, at a moment or because another thread rings.
pub struct Alarm {
    event: HANDLE,
    timer: HANDLE,
    rung: AtomicBool,
}

unsafe impl Send for Alarm {}
unsafe impl Sync for Alarm {}

impl Alarm {
    pub fn new() -> Arc<Alarm> {
        let (event, timer) = unsafe {
            (
                CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()),
                CreateWaitableTimerExW(std::ptr::null(), std::ptr::null(), CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS),
            )
        };
        assert!(!event.is_null() && !timer.is_null(), "no event or timer: {}", io::Error::last_os_error());
        Arc::new(Alarm { event, timer, rung: AtomicBool::new(false) })
    }

    pub fn ring(&self) {
        if !self.rung.swap(true, Ordering::SeqCst) {
            unsafe { SetEvent(self.event) };
        }
    }

    /// Returns when someone has rung since the last wait, or after `limit`.
    pub fn wait(&self, limit: Duration) {
        if self.rung.swap(false, Ordering::SeqCst) || limit.is_zero() {
            return;
        }
        let due = -(i64::try_from(limit.as_nanos() / 100).unwrap_or(i64::MAX).max(1));
        let handles = [self.event, self.timer];
        unsafe {
            SetWaitableTimer(self.timer, &due, 0, None, std::ptr::null(), 0);
            WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
        }
        self.rung.store(false, Ordering::SeqCst);
    }
}

impl Drop for Alarm {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.event);
            CloseHandle(self.timer);
        }
    }
}

impl Wake for Alarm {
    fn wake(self: Arc<Self>) {
        self.ring();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ring();
    }
}

fn ioctl<T>(socket: RawSocket, code: u32, value: &T) -> io::Result<()> {
    let mut got = 0u32;
    let result = unsafe {
        WSAIoctl(socket as SOCKET, code, std::ptr::from_ref(value).cast(), size_of::<T>() as u32, std::ptr::null_mut(), 0, &mut got, std::ptr::null_mut(), None)
    };
    if result == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })) }
}

/// A closed port refuses at once: without this Windows sends the SYN again for two seconds.
pub fn refuse_quickly(socket: &impl AsRawSocket) {
    // The limits of Windows: a round trip of at least 300 ms, and no second SYN.
    let params = TCP_INITIAL_RTO_PARAMETERS { Rtt: 3000, MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8 };
    let _ = ioctl(socket.as_raw_socket(), SIO_TCP_INITIAL_RTO, &params);
}

/// A UDP socket that serves many: that one of them is gone is no error of the socket.
pub fn ignore_unreachable(socket: &UdpSocket) {
    let _ = ioctl(socket.as_raw_socket(), SIO_UDP_CONNRESET, &0u32);
}

/// Waits until the socket has a datagram, at most `limit` milliseconds.
pub fn wait_readable(socket: &UdpSocket, limit: i32) -> bool {
    let mut poll = WSAPOLLFD { fd: socket.as_raw_socket() as SOCKET, events: POLLRDNORM, revents: 0 };
    unsafe { WSAPoll(&mut poll, 1, limit) > 0 }
}

fn wait_writable(socket: &UdpSocket, limit: i32) -> bool {
    let mut poll = WSAPOLLFD { fd: socket.as_raw_socket() as SOCKET, events: POLLWRNORM, revents: 0 };
    unsafe { WSAPoll(&mut poll, 1, limit) > 0 }
}

/// Sends one datagram; a full buffer is waited for a little.
pub fn send_to(socket: &UdpSocket, data: &[u8], to: SocketAddr) -> io::Result<()> {
    for _ in 0..4 {
        match socket.send_to(data, to) {
            Ok(_) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_writable(socket, 5);
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

/// Set once the system does not cut large sends into datagrams.
static NO_SEGMENTS: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct Control {
    header: CMSGHDR,
    size: u32,
    pad: u32,
}

/// Sends `data` as datagrams of `size` bytes each, the last one possibly shorter, with one
/// call where the system can.
pub fn send_segments(socket: &UdpSocket, data: &[u8], size: usize, to: SocketAddr) -> io::Result<()> {
    if data.len() <= size {
        return send_to(socket, data, to);
    }
    if !NO_SEGMENTS.load(Ordering::Relaxed) {
        let addr = socket2::SockAddr::from(to);
        let mut buffer = WSABUF { len: data.len() as u32, buf: data.as_ptr().cast_mut() };
        // One control message: the header, then the size as 32 bits, padded to eight.
        let mut control = Control {
            header: CMSGHDR { cmsg_len: size_of::<CMSGHDR>() + 4, cmsg_level: IPPROTO_UDP, cmsg_type: UDP_SEND_MSG_SIZE },
            size: size as u32,
            pad: 0,
        };
        let _ = control.pad;
        let message = WSAMSG {
            name: addr.as_ptr().cast_mut().cast(),
            namelen: addr.len(),
            lpBuffers: &mut buffer,
            dwBufferCount: 1,
            Control: WSABUF { len: size_of::<Control>() as u32, buf: (&raw mut control).cast() },
            dwFlags: 0,
        };
        for _ in 0..4 {
            let mut sent = 0u32;
            let result = unsafe { WSASendMsg(socket.as_raw_socket() as SOCKET, &message, 0, &mut sent, std::ptr::null_mut(), None) };
            if result == 0 {
                return Ok(());
            }
            let code = unsafe { WSAGetLastError() };
            if code == WSAEWOULDBLOCK {
                wait_writable(socket, 5);
                continue;
            }
            if matches!(code, WSAEINVAL | WSAENOPROTOOPT | WSAEOPNOTSUPP) {
                NO_SEGMENTS.store(true, Ordering::Relaxed);
                break;
            }
            return Err(io::Error::from_raw_os_error(code));
        }
    }
    for part in data.chunks(size) {
        send_to(socket, part, to)?;
    }
    Ok(())
}
