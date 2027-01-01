// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The reliable part of OpenVPN: numbered packets that are acknowledged and sent again, so that
//! TLS gets its bytes in order.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

pub const SOFT_RESET: u8 = 3;
pub const CONTROL: u8 = 4;
pub const ACK: u8 = 5;
pub const DATA_V1: u8 = 6;
pub const RESET_CLIENT: u8 = 7;
pub const RESET_SERVER: u8 = 8;
pub const DATA_V2: u8 = 9;
pub const RESET_CLIENT_V3: u8 = 10;
pub const CONTROL_WKC: u8 = 11;

pub type Sid = [u8; 8];

/// What is in a control packet once its protection is off.
pub struct Parsed {
    pub acks: Vec<u32>,
    /// Whom the acknowledgements are for.
    pub to: Option<Sid>,
    /// The packet's own number; an acknowledgement has none.
    pub id: Option<u32>,
    pub payload: Vec<u8>,
}

impl Parsed {
    pub fn read(op: u8, rest: &[u8]) -> Option<Parsed> {
        let (count, mut rest) = rest.split_first()?;
        if *count > 8 {
            return None;
        }
        let mut number = || {
            let (four, more) = rest.split_at_checked(4)?;
            rest = more;
            Some(u32::from_be_bytes(four.try_into().ok()?))
        };
        let acks: Vec<u32> = (0..*count).map(|_| number()).collect::<Option<_>>()?;
        let mut to = None;
        if !acks.is_empty() {
            let (sid, more) = rest.split_at_checked(8)?;
            to = Some(sid.try_into().ok()?);
            rest = more;
        }
        let mut id = None;
        if op != ACK {
            let (four, more) = rest.split_at_checked(4)?;
            id = Some(u32::from_be_bytes(four.try_into().ok()?));
            rest = more;
        }
        Some(Parsed { acks, to, id, payload: rest.to_vec() })
    }

    pub fn write(acks: &[u32], to: &Sid, id: Option<u32>, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![acks.len() as u8];
        acks.iter().for_each(|ack| out.extend_from_slice(&ack.to_be_bytes()));
        if !acks.is_empty() {
            out.extend_from_slice(to);
        }
        if let Some(id) = id {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }
}

struct Sent {
    id: u32,
    op: u8,
    payload: Vec<u8>,
    /// When it is sent again, and how long after that once more.
    due: Instant,
    wait: Duration,
    /// How many later packets have been acknowledged.
    passed: u32,
}

/// How many packets may be on their way, and how many may come ahead of a missing one.
const SEND_WINDOW: usize = 6;
const RECEIVE_WINDOW: u32 = 12;
/// Acknowledgements in a packet that carries something, and in one that does not.
pub const ACKS_WITH: usize = 4;
pub const ACKS_ALONE: usize = 8;

/// Both directions of one key's control channel.
pub struct Reliable {
    next: u32,
    sent: VecDeque<Sent>,
    queue: VecDeque<(u8, Vec<u8>)>,
    expect: u32,
    early: BTreeMap<u32, (u8, Vec<u8>)>,
    owed: VecDeque<u32>,
    /// Acknowledgements sent of late, which 2.6 repeats in case they were lost.
    recent: VecDeque<u32>,
    repeat: bool,
}

impl Reliable {
    /// Both numberings begin at `start`: one, if the resets were exchanged before there was
    /// anything to remember them.
    pub fn new(start: u32, repeat: bool) -> Reliable {
        Reliable { next: start, sent: VecDeque::new(), queue: VecDeque::new(), expect: start, early: BTreeMap::new(), owed: VecDeque::new(), recent: VecDeque::new(), repeat }
    }

    pub fn send(&mut self, op: u8, payload: Vec<u8>) {
        self.queue.push_back((op, payload));
    }

    /// The other side has these packets.
    pub fn acked(&mut self, ids: &[u32], now: Instant) {
        for id in ids {
            if let Some(at) = self.sent.iter().position(|sent| sent.id == *id) {
                self.sent.remove(at);
                for sent in self.sent.iter_mut().take(at) {
                    sent.passed += 1;
                    // Three later ones have arrived: this one is lost.
                    if sent.passed == 3 {
                        sent.due = now;
                    }
                }
            }
        }
    }

    /// Whether the other side has everything that was sent.
    pub fn idle(&self) -> bool {
        self.sent.is_empty() && self.queue.is_empty()
    }

    /// A packet has come; false if it lies beyond what can be kept.
    pub fn arrived(&mut self, id: u32, op: u8, payload: Vec<u8>) -> bool {
        if id >= self.expect.saturating_add(RECEIVE_WINDOW) {
            return false;
        }
        if !self.owed.contains(&id) {
            self.owed.push_back(id);
        }
        if id >= self.expect {
            self.early.entry(id).or_insert((op, payload));
        }
        true
    }

    /// The next packet in order, if it is there.
    pub fn next(&mut self) -> Option<(u8, Vec<u8>)> {
        let packet = self.early.remove(&self.expect)?;
        self.expect += 1;
        Some(packet)
    }

    fn acks(&mut self, most: usize) -> Vec<u32> {
        let take = self.owed.len().min(most);
        for id in self.owed.drain(..take).collect::<Vec<_>>() {
            self.recent.retain(|known| *known != id);
            self.recent.push_front(id);
        }
        self.recent.truncate(ACKS_ALONE);
        let count = if self.repeat { self.recent.len().min(most) } else { take };
        self.recent.iter().take(count).copied().collect()
    }

    /// Everything that is to be sent now: operation, acknowledgements, number and content.
    pub fn due(&mut self, now: Instant) -> Vec<(u8, Vec<u32>, Option<u32>, Vec<u8>)> {
        let mut out = Vec::new();
        while self.sent.len() < SEND_WINDOW
            && let Some((op, payload)) = self.queue.pop_front()
        {
            self.sent.push_back(Sent { id: self.next, op, payload, due: now, wait: Duration::from_secs(1), passed: 0 });
            self.next += 1;
        }
        let ready: Vec<usize> = (0..self.sent.len()).filter(|at| self.sent[*at].due <= now).collect();
        for at in ready {
            let acks = self.acks(ACKS_WITH);
            let sent = &mut self.sent[at];
            sent.wait = (sent.wait * 2).min(Duration::from_secs(60));
            sent.due = now + sent.wait;
            sent.passed = 0;
            out.push((sent.op, acks, Some(sent.id), sent.payload.clone()));
        }
        while !self.owed.is_empty() {
            let acks = self.acks(ACKS_ALONE);
            out.push((ACK, acks, None, Vec::new()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_reads_back() {
        let packet = Parsed::write(&[3, 4], b"abcdefgh", Some(9), b"tls");
        let parsed = Parsed::read(CONTROL, &packet).expect("a packet");
        assert_eq!((parsed.acks, parsed.to, parsed.id, parsed.payload), (vec![3, 4], Some(*b"abcdefgh"), Some(9), b"tls".to_vec()));
        assert!(Parsed::read(CONTROL, &packet[..20]).is_none());
        assert!(Parsed::read(ACK, &[9]).is_none(), "nine acknowledgements are too many");
        assert!(Parsed::read(ACK, &[]).is_none());
    }

    #[test]
    fn what_is_lost_is_sent_again_and_order_is_kept() {
        let start = Instant::now();
        let (mut a, mut b) = (Reliable::new(0, true), Reliable::new(0, true));
        for number in 0..10u8 {
            a.send(CONTROL, vec![number]);
        }
        let first = a.due(start);
        assert_eq!(first.len(), 6, "six at a time");
        assert!(a.due(start).is_empty());
        // The first is lost, the others arrive.
        for (op, _, id, payload) in first.into_iter().skip(1) {
            assert!(b.arrived(id.expect("a number"), op, payload));
        }
        assert!(b.next().is_none());
        let acks = b.due(start);
        assert_eq!((acks.len(), &acks[0].1), (1, &vec![5, 4, 3, 2, 1]));
        a.acked(&acks[0].1, start);
        let again = a.due(start);
        assert_eq!(again.iter().map(|packet| packet.2).collect::<Vec<_>>(), [Some(0), Some(6), Some(7), Some(8), Some(9)], "lost ones at once, and new ones");
        for (op, _, id, payload) in again {
            assert!(b.arrived(id.expect("a number"), op, payload));
        }
        let got: Vec<u8> = std::iter::from_fn(|| b.next()).map(|(_, payload)| payload[0]).collect();
        assert_eq!(got, (0..10).collect::<Vec<u8>>());
        assert!(b.idle() && !a.idle(), "a does not know yet that all has arrived");
        assert!(!b.arrived(22, CONTROL, vec![]) && b.arrived(21, CONTROL, vec![]));
        // One that comes again is acknowledged again.
        b.due(start);
        assert!(b.arrived(3, CONTROL, vec![3]) && b.next().is_none());
        assert_eq!(b.due(start)[0].1[0], 3);
        // Nothing is acknowledged: after two seconds all of it again, and what was sent twice
        // already after four.
        assert!(a.due(start + Duration::from_millis(1900)).is_empty());
        assert_eq!(a.due(start + Duration::from_millis(2100)).len(), 4);
        assert_eq!(a.due(start + Duration::from_millis(4100)).len(), 1);
    }
}
