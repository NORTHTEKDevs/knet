// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! An OpenVPN server as the command line describes it. Three presets: Riseup's gateways and
//! the relays of VPN Gate as they were measured in December 2026, and OpenVPN 2.6 as it is.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::keys::{Cipher, Digest};
use super::wrap::{StaticKey, WrapKey};
use super::{Comp, Config, Derivation, Guard, Ovpn};
use crate::facts::Facts;
use crate::options::{COMMON, Options, Usual, listeners, network};
use crate::outer;
use crate::pki::{ClientRule, Pki};
use crate::server::Server;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Preset {
    Riseup,
    Gate,
    Modern,
}

/// What a preset says where the options say nothing.
struct Given {
    host: &'static str,
    net: &'static str,
    dns: &'static [&'static str],
    auth: &'static str,
    ciphers: &'static str,
    cipher: &'static str,
    derivation: &'static str,
    client_cert: &'static str,
    ping: u64,
    ping_restart: u64,
}

const PRESETS: [(&str, Preset); 3] = [("riseup", Preset::Riseup), ("vpngate", Preset::Gate), ("modern", Preset::Modern)];

impl Preset {
    fn given(self) -> Given {
        match self {
            Preset::Riseup => Given {
                host: "gateway.vpnd.test",
                net: "10.42.0.0/21",
                dns: &[],
                auth: "SHA512",
                ciphers: "AES-256-GCM",
                cipher: "AES-256-GCM",
                derivation: "prf",
                client_cert: "ours",
                ping: 10,
                ping_restart: 30,
            },
            Preset::Gate => Given {
                // The name in the certificate of every relay, and the one that clients ask for.
                host: "opengw.net",
                net: "10.211.0.0/16",
                dns: &["10.211.254.254", "8.8.8.8"],
                auth: "SHA1",
                ciphers: "none",
                cipher: "AES-128-CBC",
                derivation: "prf",
                client_cert: "any",
                ping: 3,
                ping_restart: 10,
            },
            Preset::Modern => Given {
                host: "server.vpnd.test",
                net: "10.8.0.0/24",
                dns: &[],
                auth: "SHA256",
                ciphers: "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
                cipher: "AES-256-CBC",
                derivation: "flags",
                client_cert: "ours",
                ping: 10,
                ping_restart: 60,
            },
        }
    }
}

const OWN: [&str; 24] = [
    "preset", "pki", "host", "tls", "control", "auth", "ciphers", "cipher", "derivation", "v1", "user", "token", "client-cert", "comp", "push", "no-push", "ping", "ping-restart", "reneg", "key-switch", "hand-window", "mssfix", "fresh",
    "max-clients",
];

static TLS: [&rustls::SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];

/// Makes a folder of certificates that several servers can share.
pub fn certificates(folder: &str, args: impl Iterator<Item = String>) -> Result<(), String> {
    let options = Options::parse(args, &["preset"])?;
    let gate = options.choice("preset", "riseup", &PRESETS)? == Preset::Gate;
    // The authority of VPN Gate has a key of 4096 bits, which is work for the client too.
    Pki::new(gate, 4096)?.save(Path::new(folder))
}

/// Opens the sockets of a listener; over UDP and TCP they have the same port.
fn open(udp: bool, tcp: bool, at: SocketAddr) -> Result<(Option<UdpSocket>, Option<TcpListener>), String> {
    let mut last = String::new();
    for _ in 0..if at.port() == 0 { 50 } else { 1 } {
        let mut at = at;
        let socket = match udp.then(|| outer::udp_socket(at)).transpose() {
            Ok(socket) => socket,
            Err(error) => {
                last = error.to_string();
                continue;
            }
        };
        if let Some(socket) = &socket {
            at = socket.local_addr().map_err(|error| error.to_string())?;
        }
        match tcp.then(|| TcpListener::bind(at)).transpose() {
            Ok(listener) => return Ok((socket, listener)),
            Err(error) => last = error.to_string(),
        }
    }
    Err(format!("{at}: {last}"))
}

pub fn start(args: impl Iterator<Item = String>) -> Result<(Arc<Server>, Value), String> {
    let options = &Options::parse(args, &[&COMMON[..], &OWN[..]].concat())?;
    let preset = options.choice("preset", "riseup", &PRESETS)?;
    let given = preset.given();
    let gate = preset == Preset::Gate;
    let pki = Arc::new(match options.get("pki") {
        Some(folder) => Pki::load(Path::new(folder))?,
        None => Pki::new(gate, 2048)?,
    });
    let facts = Arc::new(Facts::default());
    let network = network(options, &facts, &Usual { net: given.net, dns: given.dns, mtu: 1500, pairs: gate }, &|| Ok(pki.clone()))?;

    let digests = ["SHA1", "SHA256", "SHA384", "SHA512"].map(|name| (name, Digest::parse(name).expect("one of ours")));
    let digest = options.choice("auth", given.auth, &digests)?;
    let cipher = |name: &str| Cipher::parse(name).ok_or(format!("{name}: no such cipher here"));
    let ciphers = match options.get("ciphers").unwrap_or(given.ciphers) {
        "none" => Vec::new(),
        list => list.split(':').map(cipher).collect::<Result<_, _>>()?,
    };
    let fallback = cipher(options.get("cipher").unwrap_or(given.cipher))?;
    let versions = options.choice("tls", "both", &[("1.3", &TLS[..1]), ("1.2", &TLS[1..]), ("both", &TLS[..])])?;
    let rule = options.choice("client-cert", given.client_cert, &[("none", ClientRule::None), ("any", ClientRule::Any), ("ours", ClientRule::Ours)])?;
    let host = options.get("host").unwrap_or(given.host);
    let (tls, shown) = pki.control(host, versions, rule)?;
    let control = options.choice("control", "plain", &["plain", "tls-auth", "tls-crypt", "tls-crypt-v2"].map(|name| (name, name)))?;
    let shared = StaticKey::generate();
    let (guard, control_key) = match control {
        "tls-auth" => (Guard::Auth(shared.clone()), shared.text()),
        "tls-crypt" => (Guard::Crypt(shared.clone()), shared.text()),
        "tls-crypt-v2" => {
            let key = WrapKey::generate();
            let text = key.client().1;
            (Guard::CryptV2(key), text)
        }
        _ => (Guard::None, String::new()),
    };
    let mut users = Vec::new();
    for text in options.all("user") {
        let (name, word) = text.split_once(':').ok_or("--user: a name, a colon and a password, please")?;
        users.push((name.to_string(), word.to_string()));
    }
    let comp = options.choice("comp", "none", &[("none", Comp::None), ("lzo-no", Comp::Lzo), ("stub", Comp::Stub), ("stub-v2", Comp::StubV2)])?;

    // What everybody is told besides addresses and times.
    let servers = network.dns.iter().map(|ip| format!("dhcp-option {} {ip}", if ip.is_ipv4() { "DNS" } else { "DNS6" }));
    let mut push: Vec<String> = match preset {
        Preset::Riseup => vec!["redirect-gateway def1 ipv6".into()],
        Preset::Gate => Vec::new(),
        Preset::Modern => vec!["redirect-gateway def1".into(), format!("route-gateway {}", network.net.host(1))],
    };
    push.extend(servers);
    push.extend(options.all("push").iter().cloned());
    push.retain(|option| !options.all("no-push").iter().any(|name| option == name || option.starts_with(&format!("{name} "))));
    // Riseup gives everybody the same IPv6 address, and nothing ever comes back to it.
    let dead6 = (preset == Preset::Riseup && network.net6.is_none()).then(|| "fd15:53b6:dead::2/64 fd15:53b6:dead::1".to_string());

    let seconds = |name: &str, usual: f64| options.read(name, usual).map(|seconds: f64| Duration::from_secs_f64(seconds.clamp(0.0, 1e6)));
    let renew = seconds("reneg", 3600.0)?;
    let config = Config {
        guard,
        digest,
        ciphers,
        fallback,
        derivation: options.choice("derivation", given.derivation, &[("prf", Derivation::Prf), ("ekm", Derivation::Ekm), ("flags", Derivation::Flags)])?,
        peer_ids: !gate && !options.has("v1"),
        users,
        token: options.has("token"),
        comp,
        net: network.net,
        net6: network.net6,
        pairs: gate,
        dead6,
        push,
        ping: options.read("ping", given.ping)?,
        ping_restart: options.read("ping-restart", given.ping_restart)?,
        renew: (!renew.is_zero()).then_some(renew),
        hand_window: seconds("hand-window", 60.0)?,
        key_switch: seconds("key-switch", 0.0)?,
        mssfix: options.read("mssfix", 1492)?,
        fresh: options.has("fresh"),
        most: options.read("max-clients", 1024)?,
        repeat_acks: !gate,
        tls,
        shown,
    };

    // The client's side of all that.
    let mut lines: Vec<String> = vec!["nobind".into(), "persist-key".into(), "persist-tun".into()];
    lines.push("remote-cert-tls server".into());
    lines.push(format!("verify-x509-name {host} name"));
    if config.ciphers.is_empty() {
        lines.push(format!("cipher {0}\ndata-ciphers {0}", fallback.name()));
    } else {
        lines.push(format!("data-ciphers {}", config.ciphers.iter().map(|cipher| cipher.name()).collect::<Vec<_>>().join(":")));
    }
    lines.push(format!("auth {}", digest.name()));
    lines.extend((!config.users.is_empty()).then(|| "auth-user-pass".to_string()));
    lines.extend(match comp {
        Comp::None => None,
        Comp::Lzo => Some("comp-lzo no".to_string()),
        Comp::Stub => Some("compress".to_string()),
        Comp::StubV2 => Some("compress stub-v2".to_string()),
    });
    let mut blocks = vec![("ca", pki.ca.clone())];
    if rule != ClientRule::None {
        blocks.extend([("cert", pki.client_cert.clone()), ("key", pki.client_key.clone())]);
    }
    if control != "plain" {
        lines.extend((control == "tls-auth").then(|| "key-direction 1".to_string()));
        blocks.push((control, control_key.clone()));
    }
    let login = !config.users.is_empty();
    let profile = |proto: &str, at: SocketAddr| if gate { relay_profile(proto, at, &lines, login, &blocks) } else { plain_profile(proto, at, &lines, &blocks) };

    let ovpn = Ovpn::new(config, facts.clone(), network.inner.clone());
    let server = Server::start("ovpn", facts, network.inner, ovpn)?;
    let (mut listen, mut profiles) = (Vec::new(), Vec::new());
    for (udp, tcp, at) in listeners(options)? {
        let (socket, listener) = open(udp, tcp, at)?;
        if let Some(socket) = socket {
            let at = socket.local_addr().map_err(|error| error.to_string())?;
            server.listen(socket)?;
            listen.push(format!("udp:{at}"));
            profiles.push(profile("udp", at));
        }
        if let Some(listener) = listener {
            let at = listener.local_addr().map_err(|error| error.to_string())?;
            server.listen_stream(listener)?;
            listen.push(format!("tcp:{at}"));
            profiles.push(profile("tcp", at));
        }
    }
    let mut ready = network.ready;
    let more = json!({
        "listen": listen,
        "profiles": profiles,
        "host": host,
        "ca": pki.ca,
        "cert": pki.client_cert,
        "key": pki.client_key,
        "control": control,
        "control_key": control_key,
    });
    ready.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
    Ok((server, ready))
}

fn plain_profile(proto: &str, at: SocketAddr, lines: &[String], blocks: &[(&str, String)]) -> String {
    let mut text = format!("client\ndev tun\nproto {proto}\nremote {} {}\n{}\nverb 3\n", at.ip(), at.port(), lines.join("\n"));
    for (name, block) in blocks {
        text += &format!("<{name}>\n{block}</{name}>\n");
    }
    text
}

/// The same in the way of VPN Gate's files: long comments, an empty line at the end of each
/// block, and carriage returns.
fn relay_profile(proto: &str, at: SocketAddr, lines: &[String], login: bool, blocks: &[(&str, String)]) -> String {
    let has = |word: &str| lines.iter().filter(|line| line.starts_with(word)).cloned().collect::<Vec<_>>().join("\n");
    let bar = "#".repeat(79);
    let mut text = String::new();
    let mut part = |about: &str, body: String| {
        text += &format!("{bar}\n");
        about.lines().for_each(|line| text += &format!("# {line}\n"));
        text += &format!("\n{body}\n\n\n");
    };
    part("OpenVPN configuration file of a pretend relay.\n\n!!! MADE BY A TEST, GOOD FOR NOTHING ELSE !!!\n\nReview it before use. The address of the server may have to be changed.", String::new());
    part("The kind of the connection.\n\n 'dev tun' is a layer 3 connection, 'dev tap' would be a layer 2 bridge.", "dev tun".into());
    part("The protocol below: either 'proto tcp' or 'proto udp'.", format!("proto {proto}"));
    part("The address and the port of the server: 'remote <HOSTNAME> <PORT>'.\nA name may stand there instead of an address.", format!("remote {} {}", at.ip(), at.port()));
    part("A proxy, for who needs one: take the semicolons away and fill it in.", ";http-proxy-retry\n;http-proxy [proxy server] [proxy port]".into());
    part("Encryption and authentication.\n\n cipher: AES-128-CBC AES-192-CBC AES-256-CBC\n auth:   SHA SHA1 SHA256 SHA384 SHA512", format!("{}\n{}\n{}", has("cipher "), has("data-ciphers "), has("auth ")));
    let login = if login { "auth-user-pass" } else { "#auth-user-pass" };
    let more = [has("comp"), has("key-direction")].into_iter().filter(|line| !line.is_empty()).map(|line| format!("\n{line}")).collect::<String>();
    part("Everything else.", format!("resolv-retry infinite\nnobind\npersist-key\npersist-tun\nclient\nverb 3\n{login}{more}"));
    for (name, block) in blocks {
        part(&format!("The part <{name}>, inside this file."), format!("<{name}>\n{block}\n</{name}>"));
    }
    text.replace('\n', "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_has_a_file_like_the_real_ones() {
        let lines: Vec<String> = ["cipher AES-128-CBC\ndata-ciphers AES-128-CBC", "auth SHA1", "nobind"].map(String::from).to_vec();
        let at = "127.77.101.1:1590".parse().unwrap();
        let text = relay_profile("tcp", at, &lines, false, &[("ca", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into())]);
        assert!(text.ends_with("\r\n") && !text.replace("\r\n", "").contains(['\r', '\n']));
        let words: Vec<&str> = text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).collect();
        let wanted = [
            "dev tun", "proto tcp", "remote 127.77.101.1 1590", ";http-proxy-retry", ";http-proxy [proxy server] [proxy port]", "cipher AES-128-CBC", "data-ciphers AES-128-CBC", "auth SHA1", "resolv-retry infinite", "nobind",
            "persist-key", "persist-tun", "client", "verb 3", "<ca>", "-----BEGIN CERTIFICATE-----", "AAAA", "-----END CERTIFICATE-----", "</ca>",
        ];
        assert_eq!(words, wanted);
        assert!(text.contains("-----END CERTIFICATE-----\r\n\r\n</ca>"));
    }

    #[test]
    fn both_sockets_get_one_port() {
        let (udp, tcp) = open(true, true, "127.0.0.1:0".parse().unwrap()).unwrap();
        assert_eq!(udp.unwrap().local_addr().unwrap().port(), tcp.unwrap().local_addr().unwrap().port());
    }
}
