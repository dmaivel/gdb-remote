//! The decoder on arbitrary bytes, as a peer may send them: no body it
//! keeps passes its limit, and every packet or notification that reads is
//! written back as the same frame.

#![no_main]

use gdb_remote::frame::{Corruption, Decoder, Frame, write_notification, write_packet};
use libfuzzer_sys::fuzz_target;

const LIMIT: usize = 4096;

fuzz_target!(|bytes: &[u8]| {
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
            Frame::Ack | Frame::Nack | Frame::Interrupt | Frame::Corrupt(_) => continue,
        }
        let again: Vec<Frame> = Decoder::with_limit(LIMIT).decode(&written).collect();
        assert_eq!(again, [frame]);
    }
});
