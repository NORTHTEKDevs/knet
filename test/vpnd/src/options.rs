// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The command line, and what both protocols need from it.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::facts::Facts;
use crate::inner::{Inner, Setup};
use crate::outer;
use crate::pki::Pki;
use crate::util::Net;

pub const HELP: &str = "\
vpnd wg   [options]     a WireGuard server
vpnd ovpn [options]     an OpenVPN server
vpnd pki DIR [options]  makes the certificates that several OpenVPN servers of one service share

For both:
  --listen ADDRESS:PORT  where clients come in, on loopback; port 0 is any free one. OpenVPN takes
                         UDP and TCP there, or only one of them: udp:127.0.0.1:0, tcp:127.0.0.1:0
  --exit ADDRESS         where the server's own connections come from (127.77.200.1)
  --net NETWORK          the addresses in the tunnel (10.42.0.0/21); the first is the server's
  --net6 NETWORK         the same for IPv6; none unless given
  --dns ADDRESS          where the name server answers (the server's address); may be repeated
  --dot ADDRESS          where it answers over TLS, on port 853; may be repeated
  --dot-name NAME        a name in its certificate, besides its addresses; may be repeated
  --names JSON           names and their addresses: {\"site.test\": \"127.77.1.5\"}
  --allow NETWORK        one more network on loopback that clients may reach (127.77.0.0/16)
  --congestion NAME      cubic, reno or bbr, for what the server sends
  --mtu NUMBER           the largest packet in the tunnel

WireGuard:
  --clients NUMBER       how many clients to make keys for (1)
  --peer KEY[,PSK]       a client that has its own key; may be repeated
  --psk                  every client gets a preshared key
  --key KEY              the server's private key
  --keepalive SECONDS    the server sends something this often
  --cookies              every handshake has to bring a cookie, as under load

OpenVPN:
  --preset NAME          riseup (unless said otherwise), vpngate, or modern: as OpenVPN 2.6 itself
  --pki DIR              the certificates that `vpnd pki` has made; else they are made anew
  --host NAME            the name in the server's certificate
  --tls VERSIONS         1.2, 1.3 or both
  --control HOW          what protects the control channel: plain, tls-auth, tls-crypt, tls-crypt-v2
  --auth DIGEST          SHA1, SHA256, SHA384 or SHA512
  --ciphers LIST         data ciphers to choose from, the best first, with colons between them; or
                         none, for a server that does not negotiate
  --cipher NAME          the data cipher for clients that do not negotiate
  --derivation HOW       data keys: prf, ekm (key-derivation tls-ekm) or flags (protocol-flags)
  --v1                   data packets without the number of the client (P_DATA_V1)
  --user NAME:PASSWORD   clients have to say who they are; may be repeated
  --token                and get a token to use from then on
  --client-cert RULE     none, any or ours
  --comp KIND            none, lzo-no, stub or stub-v2
  --push OPTION          one more option for clients; may be repeated
  --no-push OPTION       one less; may be repeated
  --ping SECONDS         and --ping-restart SECONDS, for both sides; 0 for never
  --reneg SECONDS        the server asks for new keys this often (3600); 0 for never
  --key-switch SECONDS   how long it goes on sending with the old key after that (0)
  --hand-window SECONDS  how long a client may take for the key exchange (60)
  --mssfix BYTES         how large packets outside may become by TCP inside (1492); 0 for any
  --fresh                no address is given out twice
  --max-clients NUMBER   (1024)
";

const FLAGS: [&str; 5] = ["psk", "cookies", "v1", "token", "fresh"];
pub const COMMON: [&str; 11] = ["listen", "exit", "net", "net6", "dns", "dot", "dot-name", "names", "allow", "congestion", "mtu"];

/// The options of the command line: each name with its values.
pub struct Options(HashMap<String, Vec<String>>);

impl Options {
    pub fn parse(args: impl Iterator<Item = String>, known: &[&str]) -> Result<Options, String> {
        let mut options: HashMap<String, Vec<String>> = HashMap::new();
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let name = arg.strip_prefix("--").ok_or(format!("{arg}: what is this?"))?.to_string();
            if !known.contains(&name.as_str()) {
                return Err(format!("--{name}: no such option"));
            }
            let value = if FLAGS.contains(&name.as_str()) { String::new() } else { args.next().ok_or(format!("--{name} needs a value"))? };
            options.entry(name).or_default().push(value);
        }
        Ok(Options(options))
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.all(name).last().map(String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn read<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        self.get(name).map_or(Ok(default), |text| text.parse().map_err(|_| format!("--{name}: {text} will not do")))
    }

    /// One of several words, each with what it stands for.
    pub fn choice<T: Clone>(&self, name: &str, default: &str, words: &[(&str, T)]) -> Result<T, String> {
        let text = self.get(name).unwrap_or(default);
        let found = words.iter().find(|(word, _)| word.eq_ignore_ascii_case(text)).map(|(_, value)| value.clone());
        found.ok_or_else(|| format!("--{name}: {text} is none of {}", words.iter().map(|(word, _)| *word).collect::<Vec<_>>().join(", ")))
    }

    fn net(&self, name: &str) -> Result<Option<Net>, String> {
        self.get(name).map(|text| Net::parse(text).ok_or(format!("--{name}: {text} is no network"))).transpose()
    }

    fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        self.all(name).iter().map(|text| text.parse().map_err(|_| format!("--{name}: {text} is no address"))).collect()
    }
}

/// The network inside.
pub struct Network {
    pub inner: Arc<Inner>,
    pub net: Net,
    pub net6: Option<Net>,
    pub dns: Vec<IpAddr>,
    /// What tests need to know about it.
    pub ready: Value,
}

/// How the network inside is unless the options say otherwise.
pub struct Usual<'a> {
    pub net: &'a str,
    pub dns: &'a [&'a str],
    pub mtu: usize,
    /// Clients come in pairs with an address of the server's.
    pub pairs: bool,
}

/// The network inside, as the options describe it. `pki` is asked for when names go over TLS.
pub fn network(options: &Options, facts: &Arc<Facts>, usual: &Usual, pki: &dyn Fn() -> Result<Arc<Pki>, String>) -> Result<Network, String> {
    let net = options.net("net")?.unwrap_or(Net::parse(usual.net).expect("a network"));
    if !net.addr.is_ipv4() || !(8..=29).contains(&net.len) {
        return Err("--net: an IPv4 network with 8 to 29 bits, please".into());
    }
    let net6 = options.net("net6")?;
    if net6.is_some_and(|net6| net6.addr.is_ipv4() || net6.len > 112) {
        return Err("--net6: an IPv6 network with at most 112 bits, please".into());
    }
    let gateway = net.host(if usual.pairs { 2 } else { 1 });
    let mut dns = options.addresses("dns")?;
    if dns.is_empty() {
        dns = usual.dns.iter().map(|text| text.parse().expect("an address")).collect();
    }
    if dns.is_empty() {
        dns.push(gateway);
    }
    let dot = options.addresses("dot")?;
    let mut tls = None;
    let mut ready = json!({"dns": dns.iter().map(IpAddr::to_string).collect::<Vec<_>>(), "gateway": gateway.to_string()});
    if !dot.is_empty() {
        let pki = pki()?;
        let names = options.all("dot-name").iter().cloned().chain(dot.iter().map(IpAddr::to_string)).collect();
        tls = Some(pki.names(names)?);
        ready["dot"] = json!({"addresses": dot.iter().map(IpAddr::to_string).collect::<Vec<_>>(), "ca": pki.ca});
    }
    let mut gateways = vec![Net { addr: gateway, len: net.len }];
    gateways.extend(net6.map(|net6| Net { addr: net6.host(1), len: net6.len }));
    let setup = Setup {
        exit: options.read("exit", Ipv4Addr::new(127, 77, 200, 1))?,
        mtu: options.read("mtu", usual.mtu)?,
        gateways,
        pairs: usual.pairs,
        name_servers: dns.clone(),
        tls_servers: dot,
        tls,
        congestion: options.get("congestion").unwrap_or("cubic").into(),
    };
    if !setup.exit.is_loopback() {
        return Err(format!("--exit: {} is not on loopback", setup.exit));
    }
    if !(576..=9000).contains(&setup.mtu) {
        return Err("--mtu: from 576 to 9000, please".into());
    }
    let inner = Inner::new(setup, facts.clone())?;
    for text in options.all("allow") {
        inner.rules.allow(text)?;
    }
    for text in options.all("names") {
        inner.names.set(&serde_json::from_str(text).map_err(|error| format!("--names: {error}"))?)?;
    }
    Ok(Network { inner, net, net6, dns, ready })
}

/// Where clients may come in: over UDP, over TCP, or both on one port.
pub fn listeners(options: &Options) -> Result<Vec<(bool, bool, SocketAddr)>, String> {
    let mut all = Vec::new();
    for text in options.all("listen") {
        let (udp, tcp, at) = match text.split_once(':') {
            Some(("udp", at)) => (true, false, at),
            Some(("tcp", at)) => (false, true, at),
            _ => (true, true, text.as_str()),
        };
        all.push((udp, tcp, outer::loopback_only(at.parse().map_err(|_| format!("--listen: {text} is no address and port"))?)?));
    }
    if all.is_empty() {
        all.push((true, true, SocketAddr::from(([127, 0, 0, 1], 0))));
    }
    Ok(all)
}
