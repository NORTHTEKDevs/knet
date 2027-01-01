// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The name server inside the tunnel, over UDP, TCP and TLS. It knows the names the test has
//! given it, exact ones and `*.suffix`, and says NXDOMAIN about all others.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::facts::Facts;
use crate::util::lock;

/// What the server says about a name.
#[derive(Clone, Debug, Default)]
struct Entry {
    to: Vec<IpAddr>,
    cname: Option<String>,
    rcode: u8,
    ttl: u32,
    delay: u64,
    silent: bool,
    /// Over UDP the answer is cut short, so that the client asks again over TCP.
    truncate: bool,
}

impl Entry {
    fn parse(value: &Value) -> Result<Entry, String> {
        let address = |value: &Value| value.as_str().and_then(|text| text.parse::<IpAddr>().ok()).ok_or(format!("{value} is no address"));
        let mut entry = Entry { ttl: 60, ..Entry::default() };
        match value {
            Value::String(_) => entry.to.push(address(value)?),
            Value::Array(list) => entry.to = list.iter().map(address).collect::<Result<_, _>>()?,
            Value::Object(map) => {
                for (key, value) in map {
                    match key.as_str() {
                        "to" => entry.to = Entry::parse(value)?.to,
                        "cname" => entry.cname = Some(value.as_str().ok_or("cname needs a name")?.to_lowercase()),
                        "ttl" => entry.ttl = value.as_u64().ok_or("ttl needs a number")? as u32,
                        "delay" => entry.delay = value.as_u64().ok_or("delay needs milliseconds")?,
                        "silent" => entry.silent = value.as_bool().unwrap_or(false),
                        "truncate" => entry.truncate = value.as_bool().unwrap_or(false),
                        "rcode" => {
                            entry.rcode = match value.as_str() {
                                Some("servfail") => 2,
                                Some("nxdomain") => 3,
                                Some("refused") => 5,
                                _ => return Err("rcode is servfail, nxdomain or refused".into()),
                            }
                        }
                        _ => return Err(format!("a name has to, cname, ttl, delay, silent, truncate, rcode; not {key}")),
                    }
                }
            }
            _ => return Err(format!("{value} says nothing about a name")),
        }
        Ok(entry)
    }
}

#[derive(Default)]
pub struct Names {
    table: Mutex<HashMap<String, Entry>>,
}

/// A question, as far as an answer needs it.
struct Question {
    id: [u8; 2],
    wants_recursion: bool,
    name: String,
    kind: u16,
    /// The question as it came, letters in the case they had.
    bytes: Vec<u8>,
    /// The largest answer over UDP, if the client named one.
    room: Option<u16>,
}

impl Question {
    fn parse(p: &[u8]) -> Option<Question> {
        if p.len() < 17 || p[2] & 0xf8 != 0 || p[4..6] != [0, 1] {
            return None;
        }
        let mut name = String::new();
        let mut at = 12;
        loop {
            let len = usize::from(*p.get(at)?);
            at += 1;
            if len == 0 {
                break;
            }
            if len > 63 || name.len() + len > 253 {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            name.extend(p.get(at..at + len)?.iter().map(|byte| char::from(byte.to_ascii_lowercase())));
            at += len;
        }
        let end = at + 4;
        let kind = u16::from_be_bytes(p.get(at..at + 2)?.try_into().ok()?);
        p.get(..end)?;
        // An OPT record right behind the question, as clients send it.
        let rest = &p[end..];
        let room = (rest.len() >= 11 && rest[..3] == [0, 0, 41]).then(|| u16::from_be_bytes([rest[3], rest[4]]));
        Some(Question { id: [p[0], p[1]], wants_recursion: p[2] & 1 != 0, name, kind, bytes: p[12..end].to_vec(), room })
    }
}

fn kind_name(kind: u16) -> String {
    match kind {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        65 => "HTTPS".into(),
        other => other.to_string(),
    }
}

fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out
}

impl Names {
    /// Takes names: `{"site.test": "127.77.1.5", "*.wild.test": ["127.77.1.6", "fd77::1"]}`.
    /// A name that says null is forgotten.
    pub fn set(&self, names: &Value) -> Result<(), String> {
        let map = names.as_object().ok_or("names are an object of names and addresses")?;
        let mut fresh = Vec::new();
        for (name, value) in map {
            let name = name.trim_end_matches('.').to_lowercase();
            fresh.push((name, if value.is_null() { None } else { Some(Entry::parse(value)?) }));
        }
        let mut table = lock(&self.table);
        for (name, entry) in fresh {
            match entry {
                Some(entry) => table.insert(name, entry),
                None => table.remove(&name),
            };
        }
        Ok(())
    }

    fn find(&self, name: &str) -> Option<Entry> {
        let table = lock(&self.table);
        if let Some(entry) = table.get(name) {
            return Some(entry.clone());
        }
        let mut rest = name;
        while let Some((_, suffix)) = rest.split_once('.') {
            if let Some(entry) = table.get(&format!("*.{suffix}")) {
                return Some(entry.clone());
            }
            rest = suffix;
        }
        table.get("*").cloned()
    }

    /// Answers one message, or says nothing. `over` is udp, tcp or tls.
    pub async fn answer(&self, facts: &Facts, message: &[u8], over: &'static str, client: SocketAddr) -> Option<Vec<u8>> {
        let question = Question::parse(message)?;
        let mut entry = self.find(&question.name);
        let mut records: Vec<Vec<u8>> = Vec::new();
        // Where the first answer's name is: in the question.
        let mut owner = vec![0xc0, 12];
        let mut said = String::new();
        let mut delay = entry.as_ref().map_or(0, |entry| entry.delay);
        for _ in 0..8 {
            let Some(found) = &entry else { break };
            let Some(cname) = found.cname.clone() else { break };
            let target = wire_name(&cname);
            let mut record = owner.clone();
            record.extend_from_slice(&[0, 5, 0, 1]);
            record.extend_from_slice(&found.ttl.to_be_bytes());
            record.extend_from_slice(&(target.len() as u16).to_be_bytes());
            record.extend_from_slice(&target);
            records.push(record);
            said += &format!("{cname} ");
            owner = target;
            if question.kind == 5 {
                break;
            }
            entry = self.find(&cname);
            delay += entry.as_ref().map_or(0, |entry| entry.delay);
        }
        let rcode = entry.as_ref().map_or(3, |entry| entry.rcode);
        let entry = entry.unwrap_or_default();
        if rcode == 0 {
            for ip in &entry.to {
                let (kind, bytes) = match ip {
                    IpAddr::V4(ip) => (1u16, ip.octets().to_vec()),
                    IpAddr::V6(ip) => (28, ip.octets().to_vec()),
                };
                if kind == question.kind {
                    let mut record = owner.clone();
                    record.extend_from_slice(&kind.to_be_bytes());
                    record.extend_from_slice(&[0, 1]);
                    record.extend_from_slice(&entry.ttl.to_be_bytes());
                    record.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                    record.extend_from_slice(&bytes);
                    records.push(record);
                    said += &format!("{ip} ");
                }
            }
        }
        if entry.silent {
            facts.name(&question.name, &kind_name(question.kind), over, client, "(silent)");
            return None;
        }
        let word = match rcode {
            0 if records.is_empty() => "(none)",
            0 => said.trim(),
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            _ => "REFUSED",
        };
        facts.name(&question.name, &kind_name(question.kind), over, client, word);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let truncated = over == "udp" && entry.truncate;
        if truncated {
            records.clear();
        }
        let mut out = Self::message(&question, rcode, &records, truncated);
        let room = usize::from(question.room.unwrap_or(512).max(512));
        if over == "udp" && out.len() > room {
            out = Self::message(&question, rcode, &[], true);
        }
        Some(out)
    }

    fn message(question: &Question, rcode: u8, records: &[Vec<u8>], truncated: bool) -> Vec<u8> {
        // Who gets no answer learns for how long that holds, from the owner of the zone.
        let mut soa = Vec::new();
        if records.is_empty() && matches!(rcode, 0 | 3) && !truncated {
            let mut data = wire_name("ns.vpnd.test");
            data.extend_from_slice(&wire_name("root.vpnd.test"));
            for number in [1u32, 3600, 600, 86400, 60] {
                data.extend_from_slice(&number.to_be_bytes());
            }
            soa = vec![0, 0, 6, 0, 1, 0, 0, 0, 60];
            soa.extend_from_slice(&(data.len() as u16).to_be_bytes());
            soa.extend_from_slice(&data);
        }
        let mut out = question.id.to_vec();
        out.push(0x80 | u8::from(question.wants_recursion) | if truncated { 2 } else { 0 });
        out.push(0x80 | rcode);
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, u8::from(!soa.is_empty()), 0, u8::from(question.room.is_some())]);
        out.extend_from_slice(&question.bytes);
        for record in records {
            out.extend_from_slice(record);
        }
        out.extend_from_slice(&soa);
        if question.room.is_some() {
            out.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        out
    }

    /// Answers questions on a stream until the client is done with it.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, facts: &Facts, mut stream: S, over: &'static str, client: SocketAddr) -> std::io::Result<()> {
        loop {
            let len = match tokio::time::timeout(Duration::from_secs(60), stream.read_u16()).await {
                Ok(Ok(len)) => usize::from(len),
                _ => return Ok(()),
            };
            let mut message = vec![0u8; len];
            stream.read_exact(&mut message).await?;
            if let Some(answer) = self.answer(facts, &message, over, client).await {
                let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&answer);
                stream.write_all(&framed).await?;
                stream.flush().await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(name: &str, kind: u16) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&wire_name(name));
        q.extend_from_slice(&kind.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[tokio::test]
    async fn names_are_answered_as_given() {
        let names = Names::default();
        let facts = Facts::default();
        let client = "10.0.0.2:4000".parse().unwrap();
        names
            .set(&serde_json::json!({
                "site.test": "127.77.1.5",
                "*.wild.test": ["127.77.1.6", "fd77::1"],
                "alias.test": {"cname": "site.test"},
                "bad.test": {"rcode": "servfail"},
                "quiet.test": {"silent": true},
                "cut.test": {"to": "127.77.1.7", "truncate": true},
            }))
            .unwrap();
        let get = |name: &'static str, kind: u16, over: &'static str| {
            let (names, facts) = (&names, &facts);
            async move { names.answer(facts, &ask(name, kind), over, client).await }
        };
        let a = get("SITE.test", 1, "udp").await.unwrap();
        assert_eq!((&a[..2], a[3] & 15, a[7]), (&[0xab, 0xcd][..], 0, 1));
        assert_eq!(&a[a.len() - 4..], [127, 77, 1, 5]);
        assert_eq!(&a[12..22], b"\x04SITE\x04test", "the question comes back as it was asked");
        let b = get("a.b.wild.test", 28, "udp").await.unwrap();
        assert_eq!((b[7], &b[b.len() - 2..]), (1, &[0, 1][..]));
        assert_eq!(get("wild.test", 1, "udp").await.unwrap()[3] & 15, 3, "a star stands for something");
        assert_eq!(get("other.test", 1, "udp").await.unwrap()[3] & 15, 3);
        assert_eq!(get("bad.test", 1, "udp").await.unwrap()[3] & 15, 2);
        assert!(get("quiet.test", 1, "udp").await.is_none());
        let c = get("alias.test", 1, "udp").await.unwrap();
        assert_eq!((c[7], &c[c.len() - 4..]), (2, &[127, 77, 1, 5][..]));
        assert_eq!(get("cut.test", 1, "udp").await.unwrap()[2] & 2, 2);
        assert_eq!(get("cut.test", 1, "tcp").await.unwrap()[7], 1);
        let none = get("site.test", 28, "udp").await.unwrap();
        assert_eq!((none[3] & 15, none[7], none[9]), (0, 0, 1), "the name exists and has no such address");
        assert_eq!(facts.names_total.load(std::sync::atomic::Ordering::Relaxed), 10);
        assert!(names.answer(&facts, b"\x00\x01\x01\x00\x00\x01", "udp", client).await.is_none());
    }
}
