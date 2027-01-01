// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The same sizes, offsets and structures as the Kryos code claims, built with
//! windows-sys. `layout layout` and `layout bytes` print lines to diff.
use std::mem::{offset_of, size_of, zeroed};
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
use windows_sys::Win32::System::Threading::{PROCESS_INFORMATION, STARTUPINFOW};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
unsafe fn raw<T>(p: *const T, n: usize) -> Vec<u8> {
    std::slice::from_raw_parts(p.cast::<u8>(), n).to_vec()
}
/// The structure with the 8 bytes at each pointer offset zeroed.
unsafe fn flat<T>(v: &T, pointers: &[usize]) -> String {
    let mut b = raw(v, size_of::<T>());
    for &at in pointers {
        b[at..at + 8].fill(0);
    }
    hex(&b)
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
unsafe fn wide_hex(p: *const u16) -> String {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    hex(&raw(p, n * 2))
}
fn guid_hex(g: &GUID) -> String {
    hex(unsafe { &raw(g, 16) })
}

fn layout() {
    macro_rules! size {
        ($name:literal, $t:ty) => {
            println!("{}.size {}", $name, size_of::<$t>())
        };
    }
    macro_rules! off {
        ($name:literal, $t:ty, $($f:tt)+) => {
            println!("{} {}", $name, offset_of!($t, $($f)+))
        };
    }
    size!("FWPM_SESSION0", FWPM_SESSION0);
    off!("FWPM_SESSION0.displayData.name", FWPM_SESSION0, displayData.name);
    off!("FWPM_SESSION0.flags", FWPM_SESSION0, flags);
    off!("FWPM_SESSION0.txnWaitTimeoutInMSec", FWPM_SESSION0, txnWaitTimeoutInMSec);
    size!("FWPM_PROVIDER0", FWPM_PROVIDER0);
    off!("FWPM_PROVIDER0.providerKey", FWPM_PROVIDER0, providerKey);
    off!("FWPM_PROVIDER0.displayData.name", FWPM_PROVIDER0, displayData.name);
    size!("FWPM_SUBLAYER0", FWPM_SUBLAYER0);
    off!("FWPM_SUBLAYER0.subLayerKey", FWPM_SUBLAYER0, subLayerKey);
    off!("FWPM_SUBLAYER0.displayData.name", FWPM_SUBLAYER0, displayData.name);
    off!("FWPM_SUBLAYER0.providerKey", FWPM_SUBLAYER0, providerKey);
    off!("FWPM_SUBLAYER0.weight", FWPM_SUBLAYER0, weight);
    size!("FWPM_FILTER0", FWPM_FILTER0);
    off!("FWPM_FILTER0.displayData.name", FWPM_FILTER0, displayData.name);
    off!("FWPM_FILTER0.flags", FWPM_FILTER0, flags);
    off!("FWPM_FILTER0.providerKey", FWPM_FILTER0, providerKey);
    off!("FWPM_FILTER0.layerKey", FWPM_FILTER0, layerKey);
    off!("FWPM_FILTER0.subLayerKey", FWPM_FILTER0, subLayerKey);
    off!("FWPM_FILTER0.weight", FWPM_FILTER0, weight);
    off!("FWPM_FILTER0.numFilterConditions", FWPM_FILTER0, numFilterConditions);
    off!("FWPM_FILTER0.filterCondition", FWPM_FILTER0, filterCondition);
    off!("FWPM_FILTER0.action", FWPM_FILTER0, action);
    size!("FWPM_FILTER_CONDITION0", FWPM_FILTER_CONDITION0);
    off!("FWPM_FILTER_CONDITION0.fieldKey", FWPM_FILTER_CONDITION0, fieldKey);
    off!("FWPM_FILTER_CONDITION0.matchType", FWPM_FILTER_CONDITION0, matchType);
    off!("FWPM_FILTER_CONDITION0.conditionValue.type", FWPM_FILTER_CONDITION0, conditionValue.r#type);
    off!("FWPM_FILTER_CONDITION0.conditionValue.value", FWPM_FILTER_CONDITION0, conditionValue.Anonymous);
    size!("MIB_IPFORWARD_ROW2", MIB_IPFORWARD_ROW2);
    off!("MIB_IPFORWARD_ROW2.InterfaceLuid", MIB_IPFORWARD_ROW2, InterfaceLuid);
    off!("MIB_IPFORWARD_ROW2.InterfaceIndex", MIB_IPFORWARD_ROW2, InterfaceIndex);
    off!("MIB_IPFORWARD_ROW2.DestinationPrefix.Prefix", MIB_IPFORWARD_ROW2, DestinationPrefix.Prefix);
    off!("MIB_IPFORWARD_ROW2.DestinationPrefix.PrefixLength", MIB_IPFORWARD_ROW2, DestinationPrefix.PrefixLength);
    off!("MIB_IPFORWARD_ROW2.NextHop", MIB_IPFORWARD_ROW2, NextHop);
    off!("MIB_IPFORWARD_ROW2.Metric", MIB_IPFORWARD_ROW2, Metric);
    off!("MIB_IPFORWARD_ROW2.Protocol", MIB_IPFORWARD_ROW2, Protocol);
    size!("MIB_UNICASTIPADDRESS_ROW", MIB_UNICASTIPADDRESS_ROW);
    off!("MIB_UNICASTIPADDRESS_ROW.Address", MIB_UNICASTIPADDRESS_ROW, Address);
    off!("MIB_UNICASTIPADDRESS_ROW.InterfaceLuid", MIB_UNICASTIPADDRESS_ROW, InterfaceLuid);
    off!("MIB_UNICASTIPADDRESS_ROW.PrefixOrigin", MIB_UNICASTIPADDRESS_ROW, PrefixOrigin);
    off!("MIB_UNICASTIPADDRESS_ROW.ValidLifetime", MIB_UNICASTIPADDRESS_ROW, ValidLifetime);
    off!("MIB_UNICASTIPADDRESS_ROW.PreferredLifetime", MIB_UNICASTIPADDRESS_ROW, PreferredLifetime);
    off!("MIB_UNICASTIPADDRESS_ROW.OnLinkPrefixLength", MIB_UNICASTIPADDRESS_ROW, OnLinkPrefixLength);
    off!("MIB_UNICASTIPADDRESS_ROW.SkipAsSource", MIB_UNICASTIPADDRESS_ROW, SkipAsSource);
    off!("MIB_UNICASTIPADDRESS_ROW.DadState", MIB_UNICASTIPADDRESS_ROW, DadState);
    off!("MIB_IPFORWARD_TABLE2.Table", MIB_IPFORWARD_TABLE2, Table);
    off!("MIB_UNICASTIPADDRESS_TABLE.Table", MIB_UNICASTIPADDRESS_TABLE, Table);
    size!("MIB_IPINTERFACE_ROW", MIB_IPINTERFACE_ROW);
    off!("MIB_IPINTERFACE_ROW.Family", MIB_IPINTERFACE_ROW, Family);
    off!("MIB_IPINTERFACE_ROW.InterfaceLuid", MIB_IPINTERFACE_ROW, InterfaceLuid);
    off!("MIB_IPINTERFACE_ROW.UseAutomaticMetric", MIB_IPINTERFACE_ROW, UseAutomaticMetric);
    off!("MIB_IPINTERFACE_ROW.DadTransmits", MIB_IPINTERFACE_ROW, DadTransmits);
    off!("MIB_IPINTERFACE_ROW.SitePrefixLength", MIB_IPINTERFACE_ROW, SitePrefixLength);
    off!("MIB_IPINTERFACE_ROW.Metric", MIB_IPINTERFACE_ROW, Metric);
    off!("MIB_IPINTERFACE_ROW.NlMtu", MIB_IPINTERFACE_ROW, NlMtu);
    off!("MIB_IPINTERFACE_ROW.Connected", MIB_IPINTERFACE_ROW, Connected);
    size!("MIB_IF_ROW2", MIB_IF_ROW2);
    off!("MIB_IF_ROW2.OperStatus", MIB_IF_ROW2, OperStatus);
    size!("DNS_INTERFACE_SETTINGS", DNS_INTERFACE_SETTINGS);
    off!("DNS_INTERFACE_SETTINGS.Version", DNS_INTERFACE_SETTINGS, Version);
    off!("DNS_INTERFACE_SETTINGS.Flags", DNS_INTERFACE_SETTINGS, Flags);
    off!("DNS_INTERFACE_SETTINGS.NameServer", DNS_INTERFACE_SETTINGS, NameServer);
    size!("JOBOBJECT_EXTENDED_LIMIT_INFORMATION", JOBOBJECT_EXTENDED_LIMIT_INFORMATION);
    off!("JOBOBJECT_EXTENDED_LIMIT_INFORMATION.LimitFlags", JOBOBJECT_EXTENDED_LIMIT_INFORMATION, BasicLimitInformation.LimitFlags);
    size!("STARTUPINFOW", STARTUPINFOW);
    size!("PROCESS_INFORMATION", PROCESS_INFORMATION);
    off!("PROCESS_INFORMATION.hThread", PROCESS_INFORMATION, hThread);
    for (name, g) in [
        ("flags", FWPM_CONDITION_FLAGS),
        ("app", FWPM_CONDITION_ALE_APP_ID),
        ("interface", FWPM_CONDITION_IP_LOCAL_INTERFACE),
        ("protocol", FWPM_CONDITION_IP_PROTOCOL),
        ("local_port", FWPM_CONDITION_IP_LOCAL_PORT),
        ("remote_port", FWPM_CONDITION_IP_REMOTE_PORT),
        ("remote_address", FWPM_CONDITION_IP_REMOTE_ADDRESS),
        ("connect4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        ("accept4", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        ("connect6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ("accept6", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ] {
        println!("key {name} {}", guid_hex(&g));
    }
}

// --- the filters, written from the description on their own ---------------------

#[derive(Clone, Copy)]
enum C {
    Loopback,
    App,
    Adapter,
    Proto(u8),
    Local(u16),
    Remote(u16),
    Net4(&'static str, u8),
    Net6(&'static str, u8),
}

/// (layer, block, weight, name, conditions)
type F = (usize, bool, u8, &'static str, Vec<C>);

fn filters(kill: bool, lan: bool, quic: bool, adapter: bool) -> Vec<F> {
    use C::*;
    let mut out: Vec<F> = Vec::new();
    for l in 0..4 {
        out.push((l, false, 15, "knet itself", vec![App]));
        out.push((l, false, 15, "knet loopback", vec![Loopback]));
        if quic {
            out.push((l, true, 14, "knet no QUIC", vec![Proto(17), Remote(443)]));
        }
        if adapter {
            out.push((l, false, 13, "knet adapter", vec![Adapter]));
        }
        out.push((l, true, 12, "knet no other DNS", vec![Proto(17), Proto(6), Remote(53), Remote(853)]));
    }
    if !kill {
        return out;
    }
    for l in 0..4 {
        let v6 = l >= 2;
        out.push((l, false, 10, "knet DHCP", vec![Proto(17), Local(if v6 { 546 } else { 68 }), Remote(if v6 { 547 } else { 67 })]));
        if v6 {
            out.push((l, false, 10, "knet neighbour discovery", vec![Proto(58), Local(133), Local(134), Local(135), Local(136), Local(137)]));
        }
        if lan {
            let nets = if v6 {
                vec![Net6("fe80::", 10), Net6("fc00::", 7), Net6("ff00::", 8)]
            } else {
                vec![Net4("10.0.0.0", 8), Net4("172.16.0.0", 12), Net4("192.168.0.0", 16), Net4("169.254.0.0", 16), Net4("224.0.0.0", 4), Net4("255.255.255.255", 32)]
            };
            out.push((l, false, 10, "knet local network", nets));
        }
        out.push((l, true, 2, "knet block everything", vec![]));
    }
    out
}

const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

unsafe fn filter_line(f: &F, provider: &mut GUID, sublayer: GUID, app: &mut FWP_BYTE_BLOB, luid: &mut u64) -> String {
    let (layer, block, weight, name, conds) = f;
    let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
    let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
    let mut list: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
    for c in conds {
        let mut o: FWPM_FILTER_CONDITION0 = zeroed();
        o.matchType = FWP_MATCH_EQUAL;
        let v = &mut o.conditionValue;
        let (field, kind) = match *c {
            C::Loopback => {
                o.matchType = FWP_MATCH_FLAGS_ALL_SET;
                v.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                (FWPM_CONDITION_FLAGS, FWP_UINT32)
            }
            C::App => {
                v.Anonymous.byteBlob = app;
                (FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE)
            }
            C::Adapter => {
                v.Anonymous.uint64 = luid;
                (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64)
            }
            C::Proto(p) => {
                v.Anonymous.uint8 = p;
                (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8)
            }
            C::Local(p) => {
                v.Anonymous.uint16 = p;
                (FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16)
            }
            C::Remote(p) => {
                v.Anonymous.uint16 = p;
                (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16)
            }
            C::Net4(a, bits) => {
                let a: std::net::Ipv4Addr = a.parse().unwrap();
                v4.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: a.into(), mask: u32::MAX << (32 - bits) }));
                v.Anonymous.v4AddrMask = &mut **v4.last_mut().unwrap();
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK)
            }
            C::Net6(a, bits) => {
                let a: std::net::Ipv6Addr = a.parse().unwrap();
                v6.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: bits }));
                v.Anonymous.v6AddrMask = &mut **v6.last_mut().unwrap();
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK)
            }
        };
        o.fieldKey = field;
        o.conditionValue.r#type = kind;
        list.push(o);
    }
    let mut wname = wide(name);
    let mut r: FWPM_FILTER0 = zeroed();
    r.displayData.name = wname.as_mut_ptr();
    r.providerKey = provider;
    r.layerKey = LAYERS[*layer];
    r.subLayerKey = sublayer;
    r.weight.r#type = FWP_UINT8;
    r.weight.Anonymous.uint8 = *weight;
    r.numFilterConditions = list.len() as u32;
    if !list.is_empty() {
        r.filterCondition = list.as_mut_ptr();
    }
    r.action.r#type = if *block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT };

    let mut s = flat(&r, &[offset_of!(FWPM_FILTER0, displayData.name), offset_of!(FWPM_FILTER0, providerKey), offset_of!(FWPM_FILTER0, filterCondition)]);
    s += &format!(" name={} provider={}", wide_hex(r.displayData.name), guid_hex(&*r.providerKey));
    for c in &list {
        let v = &c.conditionValue.Anonymous;
        let (data, len): (Vec<u8>, Option<u32>) = match c.conditionValue.r#type {
            FWP_UINT64 => (raw(v.uint64, 8), None),
            FWP_V4_ADDR_MASK => (raw(v.v4AddrMask, 8), None),
            // 16 address bytes and the length; what follows is padding
            FWP_V6_ADDR_MASK => (raw(v.v6AddrMask, 17), None),
            FWP_BYTE_BLOB_TYPE => (raw((*v.byteBlob).data, (*v.byteBlob).size as usize), Some((*v.byteBlob).size)),
            _ => {
                s += &format!(" cond={}", flat(c, &[]));
                continue;
            }
        };
        s += &format!(" cond={}+", flat(c, &[offset_of!(FWPM_FILTER_CONDITION0, conditionValue.Anonymous)]));
        if let Some(n) = len {
            s += &format!("{n}:");
        }
        s += &hex(&data);
    }
    s
}

unsafe fn address(text: &str) -> SOCKADDR_INET {
    let mut s: SOCKADDR_INET = zeroed();
    match text.parse::<std::net::IpAddr>().unwrap() {
        std::net::IpAddr::V4(a) => {
            s.Ipv4.sin_family = AF_INET;
            s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
        }
        std::net::IpAddr::V6(a) => {
            s.Ipv6.sin6_family = AF_INET6;
            s.Ipv6.sin6_addr.u.Byte = a.octets();
        }
    }
    s
}

unsafe fn bytes() {
    let mut key = GUID { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
    let mut sub = key;
    for i in 0..16u8 {
        *(&mut key as *mut GUID as *mut u8).add(i as usize) = 16 + i;
        *(&mut sub as *mut GUID as *mut u8).add(i as usize) = 64 + i;
    }
    let mut id = [107u8, 0, 110, 0, 0, 0];
    let mut app = FWP_BYTE_BLOB { size: 6, data: id.as_mut_ptr() };
    let mut luid: u64 = 1688849860263936;
    let mut name = wide("knet");

    let mut s: FWPM_SESSION0 = zeroed();
    s.displayData.name = name.as_mut_ptr();
    s.flags = FWPM_SESSION_FLAG_DYNAMIC;
    s.txnWaitTimeoutInMSec = 5000;
    println!("session {} name={}", flat(&s, &[offset_of!(FWPM_SESSION0, displayData.name)]), wide_hex(s.displayData.name));
    let mut p: FWPM_PROVIDER0 = zeroed();
    p.providerKey = key;
    p.displayData.name = name.as_mut_ptr();
    println!("provider {} name={}", flat(&p, &[offset_of!(FWPM_PROVIDER0, displayData.name)]), wide_hex(p.displayData.name));
    let mut l: FWPM_SUBLAYER0 = zeroed();
    l.subLayerKey = sub;
    l.displayData.name = name.as_mut_ptr();
    l.providerKey = &mut key;
    l.weight = 0x4000;
    println!(
        "sublayer {} name={} provider={}",
        flat(&l, &[offset_of!(FWPM_SUBLAYER0, displayData.name), offset_of!(FWPM_SUBLAYER0, providerKey)]),
        wide_hex(l.displayData.name),
        guid_hex(&*l.providerKey)
    );
    let all = filters(true, true, true, true);
    for f in &all {
        println!("filter {}", filter_line(f, &mut key, sub, &mut app, &mut luid));
    }
    println!("filters_kill {}", all.len());
    println!("filters_no_kill {}", filters(false, true, true, true).len());

    let luid = NET_LUID_LH { Value: 1688849860263936 };
    for (dest, bits, hop) in [("203.0.113.7", 32u8, "192.0.2.1"), ("2001:db8::7", 128, "fe80::1"), ("0.0.0.0", 0, ""), ("::", 0, "")] {
        let mut r: MIB_IPFORWARD_ROW2 = zeroed();
        InitializeIpForwardEntry(&mut r);
        r.InterfaceLuid = luid;
        r.DestinationPrefix.Prefix = address(dest);
        r.DestinationPrefix.PrefixLength = bits;
        if hop.is_empty() {
            r.NextHop = zeroed();
            r.NextHop.si_family = r.DestinationPrefix.Prefix.si_family;
        } else {
            r.NextHop = address(hop);
        }
        r.Metric = 5;
        r.Protocol = MIB_IPPROTO_NETMGMT;
        println!("route {}", flat(&r, &[]));
    }
    for (i, (a, bits)) in [("10.99.0.2", 24u8), ("fd6b:6e65:7400::2", 64), ("2001:db8:1:2:8d1f:22c0:4be7:90aa", 128)].iter().enumerate() {
        let mut r: MIB_UNICASTIPADDRESS_ROW = zeroed();
        InitializeUnicastIpAddressEntry(&mut r);
        r.Address = address(a);
        r.InterfaceLuid = luid;
        r.OnLinkPrefixLength = *bits;
        r.SkipAsSource = i == 2;
        r.DadState = IpDadStatePreferred;
        println!("address {}", flat(&r, &[]));
    }
    for (i, servers) in ["10.99.0.1", "fd6b:6e65:7400::1", ""].iter().enumerate() {
        let mut w = wide(servers);
        let mut d: DNS_INTERFACE_SETTINGS = zeroed();
        d.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        d.Flags = u64::from(DNS_SETTING_NAMESERVER) | if i == 1 { u64::from(DNS_SETTING_IPV6) } else { 0 };
        d.NameServer = w.as_mut_ptr();
        println!("dns {} servers={}", flat(&d, &[offset_of!(DNS_INTERFACE_SETTINGS, NameServer)]), wide_hex(d.NameServer));
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("layout") => layout(),
        Some("bytes") => unsafe { bytes() },
        _ => eprintln!("layout layout|bytes"),
    }
}
