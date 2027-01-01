// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! What has happened: counters, and lists that tests ask for. Every list is bounded; what is
//! dropped from its front still counts in its total.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::util::{lock, seconds};

const RECORDS: usize = 8000;

/// One connection or UDP flow of a client.
pub struct Conn {
    at: f64,
    client: SocketAddr,
    to: SocketAddr,
    how: Mutex<&'static str>,
    pub up: AtomicU64,
    pub down: AtomicU64,
    ended: AtomicBool,
}

impl Conn {
    pub fn how(&self, how: &'static str) {
        *lock(&self.how) = how;
    }

    fn json(&self) -> Value {
        json!({
            "at": self.at,
            "client": self.client.to_string(),
            "to": self.to.to_string(),
            "how": *lock(&self.how),
            "up": self.up.load(Ordering::Relaxed),
            "down": self.down.load(Ordering::Relaxed),
            "ended": self.ended.load(Ordering::Relaxed),
        })
    }
}

/// A list of connections with its counts.
#[derive(Default)]
pub struct Conns {
    list: Mutex<VecDeque<Arc<Conn>>>,
    total: AtomicU64,
    open: AtomicU64,
}

impl Conns {
    /// Notes a connection that begins; it ends when what comes back is dropped.
    pub fn begin(self: &Arc<Conns>, client: SocketAddr, to: SocketAddr, how: &'static str) -> Open {
        let conn = Arc::new(Conn { at: seconds(), client, to, how: Mutex::new(how), up: AtomicU64::new(0), down: AtomicU64::new(0), ended: AtomicBool::new(false) });
        let mut list = lock(&self.list);
        if list.len() >= RECORDS {
            list.pop_front();
        }
        list.push_back(conn.clone());
        self.total.fetch_add(1, Ordering::Relaxed);
        self.open.fetch_add(1, Ordering::Relaxed);
        Open { conn, conns: self.clone() }
    }

    fn json(&self, most: usize) -> Value {
        let list = lock(&self.list);
        Value::Array(list.iter().skip(list.len().saturating_sub(most)).map(|conn| conn.json()).collect())
    }
}

/// A connection that goes on for as long as this lives.
pub struct Open {
    conn: Arc<Conn>,
    conns: Arc<Conns>,
}

impl std::ops::Deref for Open {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.conn
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.conn.ended.store(true, Ordering::Relaxed);
        self.conns.open.fetch_sub(1, Ordering::Relaxed);
    }
}

macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident,)*) => {
        #[derive(Default)]
        pub struct Facts {
            $($(#[$doc])* pub $name: AtomicU64,)*
            pub tcp: Arc<Conns>,
            pub udp: Arc<Conns>,
            names: Mutex<VecDeque<Value>>,
            pub names_total: AtomicU64,
            events: Mutex<VecDeque<Value>>,
            /// What was lost for want of room in the TCP connection of its client: how many
            /// packets for which port of the client's.
            crowded: Mutex<BTreeMap<u16, u64>>,
        }

        impl Facts {
            fn counters(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name.load(Ordering::Relaxed)),)*]
            }
        }
    };
}

counters! {
    /// Key exchanges that came to an end, the first ones and those after.
    handshakes,
    /// Those of them that renewed the keys of a client that was up.
    renegotiations,
    /// Clients that have said they leave.
    exits,
    /// Packets that began a session and were turned away because the server takes nobody.
    refused,
    /// Clients that were told AUTH_FAILED.
    auth_failed,
    /// Packets from outside that no session could make sense of.
    bad_packets,
    /// Packets a client sent from an address that is not its own.
    bad_source,
    /// Echo requests, and those of them that were answered.
    pings,
    pongs,
}

impl Facts {
    pub fn name(&self, name: &str, kind: &str, over: &str, client: SocketAddr, answer: &str) {
        self.names_total.fetch_add(1, Ordering::Relaxed);
        let mut names = lock(&self.names);
        if names.len() >= RECORDS {
            names.pop_front();
        }
        names.push_back(json!({"at": seconds(), "name": name, "type": kind, "over": over, "client": client.to_string(), "answer": answer}));
    }

    /// Notes something that happened to a client, for tests that look at the order of things.
    pub fn event(&self, what: &str, more: Value) {
        let mut event = json!({"at": seconds(), "what": what});
        if let (Some(event), Some(more)) = (event.as_object_mut(), more.as_object()) {
            event.extend(more.clone());
        }
        let mut events = lock(&self.events);
        if events.len() >= RECORDS {
            events.pop_front();
        }
        events.push_back(event);
    }

    /// Notes a packet for `port` of a client whose TCP connection had no room for it.
    pub fn crowded(&self, port: u16) {
        *lock(&self.crowded).entry(port).or_default() += 1;
    }

    pub fn clear(&self) {
        lock(&self.crowded).clear();
        lock(&self.tcp.list).clear();
        lock(&self.udp.list).clear();
        lock(&self.names).clear();
        lock(&self.events).clear();
    }

    /// Everything, with at most `most` entries of each list.
    pub fn json(&self, most: usize) -> Value {
        let last = |list: &Mutex<VecDeque<Value>>| {
            let list = lock(list);
            Value::Array(list.iter().skip(list.len().saturating_sub(most)).cloned().collect())
        };
        let mut out = json!({
            "now": seconds(),
            "tcp": self.tcp.json(most),
            "tcp_total": self.tcp.total.load(Ordering::Relaxed),
            "tcp_open": self.tcp.open.load(Ordering::Relaxed),
            "udp": self.udp.json(most),
            "udp_total": self.udp.total.load(Ordering::Relaxed),
            "udp_open": self.udp.open.load(Ordering::Relaxed),
            "names": last(&self.names),
            "names_total": self.names_total.load(Ordering::Relaxed),
            "events": last(&self.events),
            "crowded": *lock(&self.crowded),
        });
        let map = out.as_object_mut().expect("an object");
        for (name, value) in self.counters() {
            map.insert(name.into(), json!(value));
        }
        out
    }
}
