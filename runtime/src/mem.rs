// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! Raw memory helpers: bulk copy and zero, atomics, the internet checksum.

use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

/// Copy `n` bytes (the blocks may overlap). Returns `n`, or 0 when there is
/// nothing to do.
#[no_mangle]
pub unsafe extern "C" fn kryos_mem_copy(to: i64, from: i64, n: i64) -> i64 {
    if to == 0 || from == 0 || n <= 0 {
        return 0;
    }
    std::ptr::copy(from as *const u8, to as *mut u8, n as usize);
    n
}

#[no_mangle]
pub unsafe extern "C" fn kryos_mem_zero(p: i64, n: i64) -> i64 {
    if p == 0 || n <= 0 {
        return 0;
    }
    std::ptr::write_bytes(p as *mut u8, 0, n as usize);
    n
}

/// An unaligned or null address is not a usable atomic.
unsafe fn atomic<'a>(p: i64) -> Option<&'a AtomicI64> {
    (p != 0 && p % 8 == 0).then(|| AtomicI64::from_ptr(p as *mut i64))
}

/// Atomic add. Returns the value before, or 0 for a null or unaligned address.
#[no_mangle]
pub unsafe extern "C" fn kryos_mem_add64(p: i64, v: i64) -> i64 {
    atomic(p).map_or(0, |a| a.fetch_add(v, SeqCst))
}

/// Atomic compare and swap. 1 when the value was swapped.
#[no_mangle]
pub unsafe extern "C" fn kryos_mem_cas64(p: i64, expect: i64, value: i64) -> i64 {
    atomic(p).map_or(0, |a| a.compare_exchange(expect, value, SeqCst, SeqCst).is_ok() as i64)
}

/// RFC 1071: ones' complement sum of big-endian 16-bit words, folded to 16
/// bits and not inverted. An odd last byte is the high byte of a last word.
#[no_mangle]
pub unsafe extern "C" fn kryos_inet_sum(p: i64, n: i64, start: i64) -> i64 {
    let mut sum = fold(start as u64);
    if p != 0 && n > 0 {
        let bytes = std::slice::from_raw_parts(p as *const u8, n as usize);
        let mut words = bytes.chunks_exact(4);
        // 2^16 is 1 modulo 65535, so 32-bit words fold to the same sum.
        for w in &mut words {
            sum += u32::from_be_bytes([w[0], w[1], w[2], w[3]]) as u64;
        }
        let mut last = [0u8; 4];
        last[..words.remainder().len()].copy_from_slice(words.remainder());
        sum += u32::from_be_bytes(last) as u64;
    }
    fold(sum) as i64
}

fn fold(mut s: u64) -> u64 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_zero_and_overlap() {
        let mut b = *b"abcdefgh";
        let p = b.as_mut_ptr() as i64;
        unsafe {
            assert_eq!(kryos_mem_copy(p + 2, p, 4), 4);
            assert_eq!(&b, b"ababcdgh");
            assert_eq!(kryos_mem_zero(p + 1, 3), 3);
            assert_eq!(&b, b"a\0\0\0cdgh");
            assert_eq!(kryos_mem_copy(p, p, -5), 0);
        }
    }

    #[test]
    fn atomics_count_from_many_threads() {
        let cell = Box::new(0i64);
        let p = &*cell as *const i64 as i64;
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(move || {
                    for _ in 0..50_000 {
                        unsafe { kryos_mem_add64(p, 1) };
                    }
                });
            }
        });
        unsafe {
            assert_eq!(kryos_mem_add64(p, 0), 200_000);
            assert_eq!(kryos_mem_cas64(p, 1, 5), 0);
            assert_eq!(kryos_mem_cas64(p, 200_000, 5), 1);
            assert_eq!(kryos_mem_add64(p, 2), 5);
            assert_eq!(kryos_mem_cas64(p + 1, 0, 1), 0);
        }
    }

    fn slow(data: &[u8], start: u64) -> u64 {
        let mut s = start;
        for (i, &b) in data.iter().enumerate() {
            s += if i % 2 == 0 { (b as u64) << 8 } else { b as u64 };
        }
        fold(s)
    }

    #[test]
    fn inet_sum_matches_the_slow_version() {
        // RFC 1071's example.
        let rfc = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(unsafe { kryos_inet_sum(rfc.as_ptr() as i64, 8, 0) }, 0xddf2);
        let data: Vec<u8> = (0..1600u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        for n in [0, 1, 2, 3, 4, 5, 7, 20, 1499, 1500, 1600] {
            for start in [0i64, 1, 0xffff, 0x1234_5678] {
                let got = unsafe { kryos_inet_sum(data.as_ptr() as i64, n as i64, start) };
                assert_eq!(got as u64, slow(&data[..n], fold(start as u64)), "n {n} start {start}");
            }
        }
    }
}
