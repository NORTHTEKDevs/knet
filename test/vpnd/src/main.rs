// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! vpnd: a pretend VPN service for tests. `vpnd wg ...` is a WireGuard server and `vpnd ovpn
//! ...` an OpenVPN server, on loopback only. It says `{"event":"ready",...}` on standard
//! output once it listens, takes commands as lines of JSON on standard input, answers each
//! with a line, and ends when its input ends. See vpnd.py for all of it from Python.

mod facts;
mod inner;
mod names;
mod options;
mod outer;
mod ovpn;
mod pki;
mod server;
mod trouble;
mod util;
mod wg;
mod win;

use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::sync::Arc;

use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};

use crate::facts::Facts;
use crate::options::{COMMON, HELP, Options, Usual, listeners, network};
use crate::pki::Pki;
use crate::server::Server;
use crate::util::{b64, random, unb64};
use crate::wg::{PeerSetup, Wg};

fn key(text: &str) -> Result<[u8; 32], String> {
    unb64(text).and_then(|bytes| bytes.try_into().ok()).ok_or(format!("{text} is no key"))
}

fn wireguard(args: impl Iterator<Item = String>) -> Result<(Arc<Server>, Value), String> {
    let options = &Options::parse(args, &[&COMMON[..], &["clients", "peer", "psk", "key", "keepalive", "cookies"]].concat())?;
    let facts = Arc::new(Facts::default());
    let usual = Usual { net: "10.42.0.0/21", dns: &[], mtu: 1420, pairs: false };
    let options::Network { inner, net, net6, dns, mut ready } = network(options, &facts, &usual, &|| Pki::new(false, 0).map(Arc::new))?;
    let secret = options.get("key").map_or_else(|| Ok(random::<32>()), key)?;
    let mut peers = Vec::new();
    let psk = || options.has("psk").then(random::<32>);
    for text in options.all("peer") {
        let (public, psk) = text.split_once(',').map_or((text.as_str(), None), |(public, psk)| (public, Some(psk)));
        peers.push((key(public)?, None, psk.map(key).transpose()?));
    }
    let count: usize = options.read("clients", usize::from(peers.is_empty()))?;
    for _ in 0..count.min(1000) {
        let private = random::<32>();
        peers.push((*PublicKey::from(&StaticSecret::from(private)).as_bytes(), Some(private), psk()));
    }
    let peers: Vec<PeerSetup> = peers
        .into_iter()
        .enumerate()
        .map(|(at, (public, private, psk))| PeerSetup { public, private, psk, v4: net.host(at as u32 + 2), v6: net6.map(|net6| net6.host(at as u32 + 2)) })
        .collect();
    let mut sockets = Vec::new();
    let mut listen = Vec::new();
    for (udp, _, at) in listeners(options)? {
        if !udp {
            return Err("--listen: WireGuard knows no TCP".into());
        }
        let socket = outer::udp_socket(at).map_err(|error| format!("{at}: {error}"))?;
        listen.push(socket.local_addr().map_err(|error| error.to_string())?);
        sockets.push(socket);
    }
    let keepalive = options.read("keepalive", 0u16)?;
    // What each client puts into its configuration file.
    let public = b64(PublicKey::from(&StaticSecret::from(secret)).as_bytes());
    let clients: Vec<Value> = peers
        .iter()
        .enumerate()
        .map(|(at, peer)| {
            let mut address = format!("{}/32", peer.v4);
            let mut allowed = String::from("0.0.0.0/0");
            if let Some(v6) = peer.v6 {
                address += &format!(", {v6}/128");
                allowed += ", ::/0";
            }
            let servers: Vec<String> = dns.iter().map(IpAddr::to_string).collect();
            let mut conf = String::from("[Interface]\n");
            conf += &format!("PrivateKey = {}\n", peer.private.map_or("YOUR-PRIVATE-KEY".into(), |key| b64(&key)));
            conf += &format!("Address = {address}\nDNS = {}\n\n[Peer]\nPublicKey = {public}\n", servers.join(", "));
            if let Some(psk) = peer.psk {
                conf += &format!("PresharedKey = {}\n", b64(&psk));
            }
            conf += &format!("AllowedIPs = {allowed}\nEndpoint = {}\n", listen[0]);
            json!({
                "client": at + 1,
                "address": peer.v4.to_string(),
                "address6": peer.v6.map(|v6| v6.to_string()),
                "public": b64(&peer.public),
                "private": peer.private.map(|key| b64(&key)),
                "psk": peer.psk.map(|psk| b64(&psk)),
                "conf": conf,
            })
        })
        .collect();
    let wg = Wg::new(secret, peers, (keepalive > 0).then_some(keepalive), options.has("cookies"), facts.clone(), inner.clone());
    assert_eq!(b64(&wg.public()), public);
    let server = Server::start("wg", facts, inner, wg)?;
    for socket in sockets {
        server.listen(socket)?;
    }
    let listen: Vec<String> = listen.iter().map(|at| format!("udp:{at}")).collect();
    let map = ready.as_object_mut().expect("an object");
    map.insert("listen".into(), json!(listen));
    map.insert("public".into(), json!(public));
    map.insert("clients".into(), json!(clients));
    Ok((server, ready))
}

fn say(line: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn main() {
    util::all_or_nothing();
    let mut args = std::env::args().skip(1);
    let kind = args.next().unwrap_or_default();
    if kind == "pki" {
        let made = args.next().ok_or("where to?".to_string()).and_then(|folder| ovpn::start::certificates(&folder, args));
        if let Err(error) = made {
            eprintln!("vpnd: {error}");
            std::process::exit(2);
        }
        return;
    }
    if !matches!(kind.as_str(), "wg" | "ovpn") {
        eprint!("{HELP}");
        std::process::exit(2);
    }
    util::seconds();
    win::fine_timers();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
    let started = runtime.block_on(async { if kind == "wg" { wireguard(args) } else { ovpn::start::start(args) } });
    let (server, mut ready) = match started {
        Ok(started) => started,
        Err(error) => {
            eprintln!("vpnd: {error}");
            std::process::exit(2);
        }
    };
    let map = ready.as_object_mut().expect("an object");
    map.insert("event".into(), json!("ready"));
    map.insert("kind".into(), json!(server.kind));
    say(&ready);
    // The commands. When the input ends, whoever started this program is gone or done.
    let _context = runtime.enter();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(args) if args["do"] == "quit" => break,
            Ok(args) => {
                let mut answer = match server.command(&args) {
                    Ok(answer) => answer,
                    Err(error) => json!({"error": error}),
                };
                answer.as_object_mut().expect("an object").insert("id".into(), args["id"].clone());
                answer
            }
            Err(error) => json!({"error": format!("no JSON: {error}")}),
        };
        say(&answer);
    }
    std::process::exit(0);
}
