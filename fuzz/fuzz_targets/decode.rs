//! The decoder on arbitrary bytes, as a peer may send them: no body it
//! keeps passes its limit, and every packet or notification that reads is
//! written back as the same frame. And a link and a client reading the
//! same bytes under each policy, after a packet sent, in acknowledgment
//! mode or not: no body they give passes the limit, and what they write
//! back is at most an answer or a resend per byte read.

#![no_main]

use gdb_remote::Request;
use gdb_remote::client::{Client, ClientEvent};
use gdb_remote::frame::{Corruption, Decoder, Frame, write_notification, write_packet};
use gdb_remote::link::{Damaged, Event, Link, Nack, NoAckDamaged, Policy, TooLong};
use libfuzzer_sys::fuzz_target;

const LIMIT: usize = 4096;

const POLICIES: [Policy; 3] = [
    // Capped resends and damaged packets, a packet past the limit
    // acknowledged and failed.
    Policy {
        resends: Some(3),
        nack: Nack::Awaited,
        damaged: Damaged::Any,
        damaged_in_a_row: Some(3),
        no_ack_damaged: NoAckDamaged::Fail,
        too_long: TooLong::AckThenFail,
        notifications: false,
    },
    // Resends for ever, only a wrong checksum asked for again.
    Policy {
        resends: None,
        nack: Nack::Awaited,
        damaged: Damaged::Checksum,
        damaged_in_a_row: None,
        no_ack_damaged: NoAckDamaged::Fail,
        too_long: TooLong::Fail,
        notifications: true,
    },
    // A server by gdbserver's rules.
    Policy {
        resends: None,
        nack: Nack::LastSent,
        damaged: Damaged::Any,
        damaged_in_a_row: None,
        no_ack_damaged: NoAckDamaged::TakeBody,
        too_long: TooLong::Damaged,
        notifications: true,
    },
];

/// The packet sent before the bytes are read.
const SENT: &[u8] = b"$m401000,10#1f";

fuzz_target!(|bytes: &[u8]| {
    decoder(bytes);
    // The first byte chooses the mode and the client's call.
    let Some((&choice, bytes)) = bytes.split_first() else {
        return;
    };
    for policy in POLICIES {
        link(policy, choice, bytes);
        client(policy, choice, bytes);
    }
});

fn decoder(bytes: &[u8]) {
    let frames: Vec<Frame> = Decoder::with_limit(LIMIT).decode(bytes).collect();
    for frame in frames {
        let mut written = Vec::new();
        match &frame {
            Frame::Packet(body) => {
                assert!(body.len() <= LIMIT);
                write_packet(&mut written, body);
            }
            Frame::Notification(body) => {
                assert!(body.len() <= LIMIT);
                write_notification(&mut written, body);
            }
            Frame::Corrupt(Corruption::Checksum { body, .. }) => {
                assert!(body.len() <= LIMIT);
                continue;
            }
            _ => continue,
        }
        let again: Vec<Frame> = Decoder::with_limit(LIMIT).decode(&written).collect();
        assert_eq!(again, [frame]);
    }
}

/// The most a link may write back for `bytes`: a resend or an answer per
/// byte.
fn written_bound(bytes: &[u8]) -> usize {
    bytes.len() * SENT.len()
}

fn link(policy: Policy, choice: u8, bytes: &[u8]) {
    let mut link = Link::new(LIMIT, policy);
    if choice & 1 != 0 {
        link.start_no_ack();
    }
    let mut out = Vec::new();
    link.send(b"m401000,10", &mut out);
    assert_eq!(out, SENT);
    out.clear();
    let (head, tail) = bytes.split_at(bytes.len() / 2);
    let peeked: Vec<Frame> = link.peek(head).collect();
    let mut packets = 0;
    for event in link.receive(head, &mut out) {
        match event {
            Event::Packet(body) | Event::Notification(body) => {
                assert!(body.len() <= LIMIT);
                packets += 1;
            }
            _ => {}
        }
    }
    // Peeking saw at least the packets reading gave.
    assert!(peeked.len() >= packets);
    // The limit lowered halfway.
    link.set_limit(LIMIT / 2);
    for event in link.receive(tail, &mut out) {
        if let Event::Packet(body) | Event::Notification(body) = event {
            assert!(body.len() <= LIMIT);
        }
    }
    assert!(out.len() <= written_bound(bytes));
}

fn client(policy: Policy, choice: u8, bytes: &[u8]) {
    let mut client = Client::new(Link::new(LIMIT, policy));
    if choice & 1 != 0 {
        client.link_mut().start_no_ack();
    }
    let mut out = Vec::new();
    let request = Request::ReadMemory {
        address: 0x401000,
        length: 16,
    };
    if choice & 2 != 0 {
        assert!(client.resume(&Request::Continue(None), &mut out).is_ok());
    } else {
        assert!(client.request(&request, &mut out).is_ok());
    }
    out.clear();
    let (head, tail) = bytes.split_at(bytes.len() / 2);
    let _ = client.stop_pending(head);
    check(client.receive(head, &mut out));
    if choice & 4 != 0 {
        client.timed_out();
    }
    // A request if the client takes one; refused, it changes nothing.
    let mut sent = Vec::new();
    if client.request(&request, &mut sent).is_err() {
        assert!(sent.is_empty());
    }
    let _ = client.stop_pending(tail);
    check(client.receive(tail, &mut out));
    assert!(out.len() <= written_bound(bytes));
}

fn check(events: impl Iterator<Item = ClientEvent>) {
    for event in events {
        match event {
            ClientEvent::Reply(body)
            | ClientEvent::Stop(body)
            | ClientEvent::Output(body)
            | ClientEvent::NotAStop(body)
            | ClientEvent::Unrequested(body)
            | ClientEvent::Notification(body) => assert!(body.len() <= LIMIT),
            _ => {}
        }
    }
}
