// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! Addresses as 16 raw bytes (IPv6, or IPv4 as `::ffff:a.b.c.d`), and names.

use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};

pub(crate) fn to16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// The address behind 16 bytes: a mapped one comes back as plain IPv4.
pub(crate) fn from16(b: [u8; 16]) -> IpAddr {
    let v6 = Ipv6Addr::from(b);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

/// Text to 16 bytes at `out`. 1 when the text is an address, else 0.
#[no_mangle]
pub unsafe extern "C" fn kryos_net_parse_ip(text: i64, len: i64, out: i64) -> i64 {
    if text == 0 || out == 0 || !(2..=64).contains(&len) {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(text as *const u8, len as usize);
    let Ok(s) = std::str::from_utf8(bytes) else { return 0 };
    let ip = match s.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .and_then(|v6| v6.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6),
        None => s.parse::<IpAddr>().ok(),
    };
    let Some(ip) = ip else { return 0 };
    std::ptr::copy_nonoverlapping(to16(ip).as_ptr(), out as *mut u8, 16);
    1
}

/// 16 bytes to text at `out` (no NUL). Returns the length, or -1 when `room`
/// is too small. 45 bytes are always enough.
#[no_mangle]
pub unsafe extern "C" fn kryos_net_ip_text(addr: i64, out: i64, room: i64) -> i64 {
    if addr == 0 || out == 0 {
        return -1;
    }
    let text = from16(*(addr as *const [u8; 16])).to_string();
    if room < text.len() as i64 {
        return -1;
    }
    std::ptr::copy_nonoverlapping(text.as_ptr(), out as *mut u8, text.len());
    text.len() as i64
}

/// The system resolver. Writes up to `max` different addresses, 16 bytes each,
/// at `out`. Returns how many, or -1 when the name cannot be resolved.
#[no_mangle]
pub unsafe extern "C" fn kryos_net_resolve(host: i64, host_len: i64, out: i64, max: i64) -> i64 {
    if host == 0 || out == 0 || max <= 0 || !(1..=253).contains(&host_len) {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(host as *const u8, host_len as usize);
    let Ok(name) = std::str::from_utf8(bytes) else { return -1 };
    if name.contains('\0') {
        return -1;
    }
    let name = name.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(name);
    let found = kryos_rt::executor::io_offload(|| {
        (name, 0u16).to_socket_addrs().map(|a| a.map(|s| to16(s.ip())).collect::<Vec<_>>())
    });
    let Ok(found) = found else { return -1 };
    let mut unique: Vec<[u8; 16]> = Vec::new();
    for a in found {
        if !unique.contains(&a) && (unique.len() as i64) < max {
            unique.push(a);
        }
    }
    if unique.is_empty() {
        return -1;
    }
    std::ptr::copy_nonoverlapping(unique.as_ptr() as *const u8, out as *mut u8, unique.len() * 16);
    unique.len() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Option<[u8; 16]> {
        let mut out = [0u8; 16];
        let ok = unsafe {
            kryos_net_parse_ip(s.as_ptr() as i64, s.len() as i64, out.as_mut_ptr() as i64)
        };
        (ok == 1).then_some(out)
    }
    fn text(a: [u8; 16], room: i64) -> Option<String> {
        let mut out = [0u8; 64];
        let n = unsafe { kryos_net_ip_text(a.as_ptr() as i64, out.as_mut_ptr() as i64, room) };
        (n >= 0).then(|| String::from_utf8(out[..n as usize].to_vec()).unwrap())
    }

    #[test]
    fn parse_and_print() {
        let v4 = parse("1.2.3.4").unwrap();
        assert_eq!(v4, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4]);
        assert_eq!(text(v4, 64).unwrap(), "1.2.3.4");
        let v6 = parse("2001:0db8:0000:0000:0000:0000:0000:0001").unwrap();
        assert_eq!(parse("[2001:db8::1]"), Some(v6));
        assert_eq!(text(v6, 64).unwrap(), "2001:db8::1");
        assert_eq!(text(v6, 11).unwrap(), "2001:db8::1");
        assert_eq!(text(v6, 10), None);
        for bad in ["", "1", "1.2.3", "01.2.3.4.5", "[1.2.3.4]", "[::1", "::1]", "host.example", "fe80::1%3", " ::1"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn resolve_localhost_once_each() {
        let mut out = [0xaau8; 16 * 8];
        let n = unsafe { kryos_net_resolve(b"localhost".as_ptr() as i64, 9, out.as_mut_ptr() as i64, 8) };
        assert!(n >= 1, "{n}");
        let found: Vec<IpAddr> = (0..n as usize).map(|i| from16(out[i * 16..][..16].try_into().unwrap())).collect();
        assert!(found.iter().all(|a| a.is_loopback()), "{found:?}");
        assert!(found.windows(2).all(|w| w[0] != w[1]), "{found:?}");
        assert_eq!(out[n as usize * 16], 0xaa);
        assert_eq!(unsafe { kryos_net_resolve(b"localhost".as_ptr() as i64, 9, out.as_mut_ptr() as i64, 1) }, 1);
        let bad = b"no-such-host.invalid";
        assert_eq!(unsafe { kryos_net_resolve(bad.as_ptr() as i64, bad.len() as i64, out.as_mut_ptr() as i64, 8) }, -1);
    }
}
