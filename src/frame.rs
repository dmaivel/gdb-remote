//! Framing: packets (`$body#checksum`), notifications (`%body#checksum`),
//! acknowledgments (`+`, `-`) and the interrupt byte (0x03).
//!
//! A frame's body is what lay between its start and `#`, its runs
//! expanded: `x*n` is `x` and then `n - 29` more `x`s, the byte repeated
//! being the last of the body so far, as GDB expands it. The checksum
//! covers the bytes as sent, runs unexpanded. The body is otherwise as
//! sent: the binary data in it (an `x` reply, `qXfer` data,
//! `vFile:pread`) keeps its escapes, which [`unescape`] removes. GDB
//! expands runs while it reads a frame and unescapes a payload after, so
//! a run may repeat an escape's second byte (`}]*!` is `}]]]]]`, which
//! unescapes to `}]]]]`); unescaping while reading would repeat the
//! unescaped byte instead.
//!
//! [`Decoder`] reads a stream of bytes a frame at a time, however the
//! reads split it; [`write_packet`] and [`write_notification`] write one.
//! Whether to answer [`ACK`] or [`NACK`] is the caller's: in
//! acknowledgment mode, a packet that read is answered `+` and a
//! [`Frame::Corrupt`] one `-`; after `QStartNoAckMode`, neither.

use alloc::vec::Vec;
use core::fmt;

use crate::hex;

/// The acknowledgment of a packet received intact.
pub const ACK: u8 = b'+';
/// The request to send the last packet again (it was received corrupt).
pub const NACK: u8 = b'-';
/// The byte a client sends, between packets, to stop a running target.
pub const INTERRUPT: u8 = 0x03;
/// The escape of binary data: the byte after it is the original one with
/// bit 5 flipped (`byte ^ 0x20`).
pub const ESCAPE: u8 = b'}';
/// The longest body a [`Decoder`] keeps unless given another limit (1 MiB):
/// far above any packet size a server advertises, and a bound on what a
/// peer can make the decoder hold.
pub const DEFAULT_LIMIT: usize = 1 << 20;

/// A frame's checksum: the sum of its body's bytes as sent, modulo 256.
pub fn checksum(body: &[u8]) -> u8 {
    body.iter().fold(0, |sum, &byte| sum.wrapping_add(byte))
}

/// Appends `body` to `out` as a packet: `$`, the body, `#` and the
/// checksum in two lower-case hexadecimal digits. The body is written as
/// is: binary data in it must be escaped already ([`escape`]), and it
/// must not hold `#` or `$`, nor `*` (a run) unless it means one.
pub fn write_packet(out: &mut Vec<u8>, body: &[u8]) {
    write_frame(out, b'$', body);
}

/// Appends `body` to `out` as a notification (`%`), as [`write_packet`]
/// writes a packet.
pub fn write_notification(out: &mut Vec<u8>, body: &[u8]) {
    write_frame(out, b'%', body);
}

fn write_frame(out: &mut Vec<u8>, start: u8, body: &[u8]) {
    let sum = checksum(body);
    out.reserve(body.len() + 4);
    out.push(start);
    out.extend_from_slice(body);
    out.push(b'#');
    hex::write_byte(out, sum);
}

/// Whether binary data escapes `byte`: `$`, `#` and `}` always, and `*`,
/// which a reply would otherwise start a run with.
pub fn needs_escape(byte: u8) -> bool {
    matches!(byte, b'$' | b'#' | ESCAPE | b'*')
}

/// Appends `data` to `out` as binary data: each byte [`needs_escape`]
/// says as [`ESCAPE`] and `byte ^ 0x20`, the rest as they are.
pub fn escape(out: &mut Vec<u8>, data: &[u8]) {
    out.reserve(data.len());
    for &byte in data {
        if needs_escape(byte) {
            out.extend_from_slice(&[ESCAPE, byte ^ 0x20]);
        } else {
            out.push(byte);
        }
    }
}

/// Appends binary data `escaped` to `out`, its escapes removed.
///
/// # Errors
///
/// [`TrailingEscape`] if it ends with [`ESCAPE`]; what came before is
/// appended.
pub fn unescape(out: &mut Vec<u8>, escaped: &[u8]) -> Result<(), TrailingEscape> {
    out.reserve(escaped.len());
    let mut bytes = escaped.iter();
    while let Some(&byte) = bytes.next() {
        if byte == ESCAPE {
            let Some(&next) = bytes.next() else {
                return Err(TrailingEscape);
            };
            out.push(next ^ 0x20);
        } else {
            out.push(byte);
        }
    }
    Ok(())
}

/// Binary data ended with [`ESCAPE`], the byte it escapes missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrailingEscape;

impl fmt::Display for TrailingEscape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("binary data ends with an escape")
    }
}

impl core::error::Error for TrailingEscape {}

/// What a peer sent, a frame at a time.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// `+`.
    Ack,
    /// `-`.
    Nack,
    /// The interrupt byte, between frames.
    Interrupt,
    /// A packet that read: its body, runs expanded.
    Packet(Vec<u8>),
    /// A notification (a server's report while the target runs, in
    /// non-stop mode) that read: its body, runs expanded.
    Notification(Vec<u8>),
    /// A packet or notification that did not read.
    Corrupt(Corruption),
}

/// A packet or a notification.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `$`.
    Packet,
    /// `%`.
    Notification,
}

/// Why a frame did not read.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Corruption {
    /// Its checksum is not its bytes'. The body (runs expanded) is kept,
    /// for a caller that decides what to make of it.
    Checksum {
        /// A packet or a notification.
        kind: Kind,
        /// The checksum sent.
        sent: u8,
        /// The checksum of the bytes received.
        computed: u8,
        /// The body.
        body: Vec<u8>,
    },
    /// Its checksum was not two hexadecimal digits.
    Digits,
    /// A run was malformed: `*` with nothing before it to repeat, or a
    /// count that repeats nothing (under 30), or `#` in place of a count.
    RunLength,
    /// Its body ran past the decoder's limit; its bytes were dropped as
    /// they came.
    TooLong,
}

impl fmt::Display for Corruption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Checksum { sent, computed, .. } => {
                write!(
                    f,
                    "wrong checksum: {sent:02x} sent, {computed:02x} computed"
                )
            }
            Self::Digits => f.write_str("checksum not two hexadecimal digits"),
            Self::RunLength => f.write_str("malformed run"),
            Self::TooLong => f.write_str("body past the limit"),
        }
    }
}

/// What made the frame being read corrupt, before its checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    RunLength,
    TooLong,
}

/// Where the decoder is in the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Between frames.
    Between,
    /// In a body.
    Body,
    /// After a body's `*`: its count.
    Count,
    /// After `#`: the checksum's first digit.
    High,
    /// The checksum's second digit, the first given.
    Low(u8),
}

/// Reads a stream of bytes into [`Frame`]s, however it arrives split.
///
/// Between frames, bytes other than `+`, `-`, the interrupt, `$` and `%`
/// are ignored. A `$` inside a body starts a new packet, the partial one
/// dropped (`$` is always escaped in a body, so it means the peer started
/// over); `%` inside a body is data, as binary data does not escape it.
/// A body never holds more than the limit it started under.
#[derive(Clone, Debug)]
pub struct Decoder {
    /// The limit of the frames to come.
    limit: usize,
    /// The limit of the frame being read.
    reading: usize,
    state: State,
    kind: Kind,
    body: Vec<u8>,
    sum: u8,
    fault: Option<Fault>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// A decoder keeping bodies of up to [`DEFAULT_LIMIT`] bytes.
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_LIMIT)
    }

    /// A decoder keeping bodies of up to `limit` bytes, runs expanded;
    /// a longer one is [`Corruption::TooLong`].
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            reading: limit,
            state: State::Between,
            kind: Kind::Packet,
            body: Vec::new(),
            sum: 0,
            fault: None,
        }
    }

    /// The longest body kept, runs expanded, of the frames to come.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Sets the longest body kept to `limit` from the next frame on (a
    /// server's `PacketSize` lowering it, say). A frame being read keeps
    /// the limit it started under.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    /// The limit of the frame being read, or of the last one read once it
    /// is complete.
    pub(crate) fn frame_limit(&self) -> usize {
        self.reading
    }

    /// The frames `bytes` completes, in order; a frame they leave
    /// unfinished is completed by the bytes given next.
    pub fn decode<'a>(&'a mut self, bytes: &'a [u8]) -> impl Iterator<Item = Frame> + 'a {
        bytes.iter().filter_map(|&byte| self.push(byte))
    }

    /// Reads one byte: the frame it completes, if any.
    pub fn push(&mut self, byte: u8) -> Option<Frame> {
        match self.state {
            State::Between => match byte {
                ACK => Some(Frame::Ack),
                NACK => Some(Frame::Nack),
                INTERRUPT => Some(Frame::Interrupt),
                b'$' => {
                    self.start(Kind::Packet);
                    None
                }
                b'%' => {
                    self.start(Kind::Notification);
                    None
                }
                _ => None,
            },
            State::Body => {
                match byte {
                    b'#' => self.state = State::High,
                    b'$' => self.start(Kind::Packet),
                    b'*' => {
                        self.sum = self.sum.wrapping_add(byte);
                        self.state = State::Count;
                    }
                    _ => {
                        self.sum = self.sum.wrapping_add(byte);
                        self.append(byte, 1);
                    }
                }
                None
            }
            State::Count => {
                match byte {
                    b'#' => {
                        self.fault(Fault::RunLength);
                        self.state = State::High;
                    }
                    b'$' => self.start(Kind::Packet),
                    _ => {
                        self.sum = self.sum.wrapping_add(byte);
                        self.state = State::Body;
                        match (self.body.last().copied(), byte.checked_sub(29)) {
                            (Some(last), Some(repeat)) if repeat > 0 => {
                                self.append(last, usize::from(repeat));
                            }
                            _ => self.fault(Fault::RunLength),
                        }
                    }
                }
                None
            }
            State::High => {
                self.state = State::Low(byte);
                None
            }
            State::Low(high) => {
                self.state = State::Between;
                Some(self.finish(high, byte))
            }
        }
    }

    fn start(&mut self, kind: Kind) {
        self.state = State::Body;
        self.kind = kind;
        self.reading = self.limit;
        self.body.clear();
        self.sum = 0;
        self.fault = None;
    }

    /// Notes what made the frame corrupt; a body past the limit stays so,
    /// whatever follows.
    fn fault(&mut self, fault: Fault) {
        if self.fault != Some(Fault::TooLong) {
            self.fault = Some(fault);
        }
    }

    /// Appends `count` copies of `byte`, or drops the body if that would
    /// pass the limit.
    fn append(&mut self, byte: u8, count: usize) {
        if self.fault == Some(Fault::TooLong) {
            return;
        }
        let len = self.body.len().saturating_add(count);
        if len > self.reading {
            self.fault(Fault::TooLong);
            self.body = Vec::new();
            return;
        }
        self.body.resize(len, byte);
    }

    /// The frame whose checksum digits are `high` and `low`.
    fn finish(&mut self, high: u8, low: u8) -> Frame {
        let body = core::mem::take(&mut self.body);
        match self.fault.take() {
            Some(Fault::TooLong) => return Frame::Corrupt(Corruption::TooLong),
            Some(Fault::RunLength) => return Frame::Corrupt(Corruption::RunLength),
            None => {}
        }
        let Some(sent) = hex::pair(high, low) else {
            return Frame::Corrupt(Corruption::Digits);
        };
        if sent != self.sum {
            return Frame::Corrupt(Corruption::Checksum {
                kind: self.kind,
                sent,
                computed: self.sum,
                body,
            });
        }
        match self.kind {
            Kind::Packet => Frame::Packet(body),
            Kind::Notification => Frame::Notification(body),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn frames(bytes: &[u8]) -> Vec<Frame> {
        Decoder::new().decode(bytes).collect()
    }

    /// `body` framed with `start`, its checksum computed here.
    fn framed(start: u8, body: &[u8]) -> Vec<u8> {
        let sum = body.iter().map(|&b| u32::from(b)).sum::<u32>() % 256;
        let mut out = vec![start];
        out.extend_from_slice(body);
        out.extend_from_slice(alloc::format!("#{sum:02x}").as_bytes());
        out
    }

    #[test]
    fn frames_read_and_write_as_gdb_sends_them() {
        assert_eq!(
            frames(b"+$OK#9a-$#00\x03$S05#b8"),
            [
                Frame::Ack,
                Frame::Packet(b"OK".to_vec()),
                Frame::Nack,
                Frame::Packet(Vec::new()),
                Frame::Interrupt,
                Frame::Packet(b"S05".to_vec()),
            ]
        );
        let mut out = Vec::new();
        write_packet(&mut out, b"OK");
        assert_eq!(out, b"$OK#9a");
        out.clear();
        write_notification(&mut out, b"Stop:T05");
        assert_eq!(out, framed(b'%', b"Stop:T05"));
    }

    #[test]
    fn checksum_digits_read_in_either_case() {
        assert_eq!(frames(b"$OK#9A"), [Frame::Packet(b"OK".to_vec())]);
        assert_eq!(frames(b"$OK#9g"), [Frame::Corrupt(Corruption::Digits)]);
    }

    #[test]
    fn runs_expand_and_the_checksum_covers_them_as_sent() {
        // GDB's manual: `0* ` is `0000`.
        assert_eq!(
            frames(&framed(b'$', b"0* ")),
            [Frame::Packet(b"0000".to_vec())]
        );
        // A run repeats the body's last byte, which may come from a run.
        assert_eq!(
            frames(&framed(b'$', b"a*!*!")),
            [Frame::Packet(vec![b'a'; 9])]
        );
    }

    #[test]
    fn a_run_after_an_escape_repeats_its_second_byte() {
        assert_eq!(
            frames(&framed(b'$', b"}]*!")),
            [Frame::Packet(b"}]]]]]".to_vec())]
        );
        let mut data = Vec::new();
        unescape(&mut data, b"}]]]]]").unwrap();
        assert_eq!(data, b"}]]]]");
    }

    #[test]
    fn malformed_runs_are_corrupt_and_reading_goes_on() {
        // Nothing to repeat; a count repeating nothing; `#` for a count.
        for body in [&b"*!"[..], b"a*\x1d", b"a*"] {
            let mut bytes = framed(b'$', body);
            bytes.extend_from_slice(b"$OK#9a");
            assert_eq!(
                frames(&bytes),
                [
                    Frame::Corrupt(Corruption::RunLength),
                    Frame::Packet(b"OK".to_vec())
                ],
                "{body:?}"
            );
        }
    }

    #[test]
    fn a_wrong_checksum_keeps_the_body() {
        assert_eq!(
            frames(b"%Stop:T05#00"),
            [Frame::Corrupt(Corruption::Checksum {
                kind: Kind::Notification,
                sent: 0,
                computed: checksum(b"Stop:T05"),
                body: b"Stop:T05".to_vec(),
            })]
        );
    }

    #[test]
    fn a_dollar_starts_over_and_a_percent_is_data() {
        assert_eq!(frames(b"$abc$OK#9a"), [Frame::Packet(b"OK".to_vec())]);
        assert_eq!(
            frames(&framed(b'$', b"a%b")),
            [Frame::Packet(b"a%b".to_vec())]
        );
    }

    #[test]
    fn noise_between_frames_is_ignored() {
        assert_eq!(frames(b"xyz\r\n$OK#9a"), [Frame::Packet(b"OK".to_vec())]);
    }

    #[test]
    fn bodies_past_the_limit_are_dropped_and_reading_goes_on() {
        for body in [&b"abcde"[..], b"a*~"] {
            let mut bytes = framed(b'$', body);
            bytes.extend_from_slice(b"$OK#9a");
            assert_eq!(
                Decoder::with_limit(4).decode(&bytes).collect::<Vec<_>>(),
                [
                    Frame::Corrupt(Corruption::TooLong),
                    Frame::Packet(b"OK".to_vec())
                ],
                "{body:?}"
            );
        }
        assert_eq!(
            Decoder::with_limit(4)
                .decode(b"$abcd#8a")
                .collect::<Vec<_>>(),
            [Frame::Packet(b"abcd".to_vec())]
        );
    }

    #[test]
    fn a_new_limit_holds_from_the_next_frame() {
        // Lowered while a frame is read: that frame keeps the old limit,
        // the next one has the new.
        let mut decoder = Decoder::with_limit(8);
        assert_eq!(decoder.decode(b"$abc").count(), 0);
        decoder.set_limit(2);
        assert_eq!(decoder.limit(), 2);
        assert_eq!(
            decoder.decode(b"de#ef$abc#26").collect::<Vec<_>>(),
            [
                Frame::Packet(b"abcde".to_vec()),
                Frame::Corrupt(Corruption::TooLong)
            ]
        );
        // Raised while a frame is read: that frame keeps the old limit.
        assert_eq!(decoder.decode(b"$ab").count(), 0);
        decoder.set_limit(8);
        assert_eq!(
            decoder.decode(b"c#26$abc#26").collect::<Vec<_>>(),
            [
                Frame::Corrupt(Corruption::TooLong),
                Frame::Packet(b"abc".to_vec())
            ]
        );
    }

    #[test]
    fn frames_read_the_same_however_the_stream_is_split() {
        let mut stream = b"+".to_vec();
        stream.extend(framed(b'$', b"T05thread:1;*!"));
        stream.extend(b"\x03-");
        stream.extend(framed(b'%', b"Stop:S05"));
        stream.extend(b"$OK#00");
        let whole = frames(&stream);
        assert_eq!(whole.len(), 6);
        for split in 0..=stream.len() {
            let (head, tail) = stream.split_at(split);
            let mut decoder = Decoder::new();
            let mut parts: Vec<Frame> = decoder.decode(head).collect();
            parts.extend(decoder.decode(tail));
            assert_eq!(parts, whole, "split at {split}");
        }
    }

    #[test]
    fn escapes_round_trip_every_byte() {
        let data: Vec<u8> = (0..=u8::MAX).collect();
        let mut escaped = Vec::new();
        escape(&mut escaped, &data);
        assert!(!escaped.iter().any(|&b| matches!(b, b'$' | b'#' | b'*')));
        let mut back = Vec::new();
        unescape(&mut back, &escaped).unwrap();
        assert_eq!(back, data);
        assert_eq!(unescape(&mut Vec::new(), b"ab}"), Err(TrailingEscape));
    }
}
