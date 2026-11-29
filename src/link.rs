//! A link: the framing and acknowledgments under the packets, for a client
//! or a server, without I/O.
//!
//! [`Link::send`] frames a packet into an out buffer and keeps it for a
//! resend; [`Link::receive`] reads the peer's bytes into [`Event`]s and
//! writes what they ask back (`+`, `-`, the packet again) to an out
//! buffer. The caller writes the out buffer to the peer and owns the
//! timing: the link reads no clock.
//!
//! In acknowledgment mode a packet that reads is answered `+` as it
//! arrives, and a packet sent is acknowledged by the peer's `+`, or by its
//! reply when the `+` is lost. After `QStartNoAckMode` is answered `OK`
//! ([`Link::start_no_ack`]), neither side acknowledges. Notifications are
//! never acknowledged. What the protocol leaves open (how many times to
//! resend, what to do with a damaged packet, with one past the limit) is
//! the caller's [`Policy`].

use alloc::vec::Vec;
use core::fmt;

use crate::frame::{self, Corruption, Decoder, Frame, Kind};

/// What a link does where the protocol leaves the choice to each side.
///
/// Start from [`Policy::GDB`] (a client, as GDB is one) or
/// [`Policy::GDBSERVER`] (a server, as gdbserver is one) and change what
/// differs with the `with_` methods:
///
/// ```
/// use gdb_remote::link::{Policy, TooLong};
///
/// const POLICY: Policy = Policy::GDB.with_resends(None).with_too_long(TooLong::Fail);
/// assert_eq!(POLICY.resends, None);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// How many times a packet is sent again on `-` before
    /// [`LinkError::Refused`]; `None`: for ever.
    pub resends: Option<usize>,
    /// Which packet a `-` asks for.
    pub nack: Nack,
    /// What a packet of the peer's is while the acknowledgment of the
    /// packet sent is awaited.
    pub early_reply: EarlyReply,
    /// Which damaged frames are answered `-` in acknowledgment mode.
    pub damaged: Damaged,
    /// How many damaged frames in a row are answered `-` before
    /// [`LinkError::Damaged`]; `None`: for ever. A packet that reads ends
    /// the row.
    pub damaged_in_a_row: Option<usize>,
    /// How a row of damaged frames ends once
    /// [`damaged_in_a_row`](Self::damaged_in_a_row) were answered `-`.
    pub give_up: GiveUp,
    /// What a damaged frame is after `QStartNoAckMode`, when nothing can
    /// ask for it again.
    pub no_ack_damaged: NoAckDamaged,
    /// What a packet past the limit is.
    pub too_long: TooLong,
    /// Whether notifications are [`Event::Notification`]s; else they are
    /// dropped.
    pub notifications: bool,
}

impl Policy {
    /// A client's, as GDB's `remote.c` has it: a packet is sent again on
    /// `-` three times at most; a packet that comes before the `+` is an
    /// old reply whose `+` was lost, answered `+` and dropped; a damaged
    /// frame (a notification too) is answered `-` three times in a row,
    /// the third followed by `+` ("ignoring packet error"); after
    /// `QStartNoAckMode` the checksum is not checked. Notifications are
    /// given. Where GDB has no rule, the link needs one: GDB grows its
    /// buffer for any packet, and here a packet past the limit is answered
    /// `+` and fails; GDB takes checksum digits that are not hexadecimal as
    /// an error, and here they are damage like any other.
    pub const GDB: Self = Self {
        resends: Some(3),
        nack: Nack::Awaited,
        early_reply: EarlyReply::Drop,
        damaged: Damaged::Any,
        damaged_in_a_row: Some(3),
        give_up: GiveUp::Acknowledged,
        no_ack_damaged: NoAckDamaged::TakeBody,
        too_long: TooLong::AckThenFail,
        notifications: true,
    };

    /// A server's, as gdbserver's `remote-utils.cc` has it: a packet is
    /// sent again until it is acknowledged; a packet whose checksum is
    /// wrong is answered `-` for as long as it comes so, and anything else
    /// that does not read fails; a packet past the limit is answered `-`
    /// and fails; after `QStartNoAckMode` a damaged packet fails.
    /// Notifications are dropped.
    pub const GDBSERVER: Self = Self {
        resends: None,
        nack: Nack::Awaited,
        early_reply: EarlyReply::Ack,
        damaged: Damaged::Checksum,
        damaged_in_a_row: None,
        give_up: GiveUp::Unanswered,
        no_ack_damaged: NoAckDamaged::Fail,
        too_long: TooLong::NackThenFail,
        notifications: false,
    };

    /// With [`resends`](Self::resends) set.
    #[must_use]
    pub const fn with_resends(mut self, resends: Option<usize>) -> Self {
        self.resends = resends;
        self
    }

    /// With [`nack`](Self::nack) set.
    #[must_use]
    pub const fn with_nack(mut self, nack: Nack) -> Self {
        self.nack = nack;
        self
    }

    /// With [`early_reply`](Self::early_reply) set.
    #[must_use]
    pub const fn with_early_reply(mut self, early_reply: EarlyReply) -> Self {
        self.early_reply = early_reply;
        self
    }

    /// With [`damaged`](Self::damaged) set.
    #[must_use]
    pub const fn with_damaged(mut self, damaged: Damaged) -> Self {
        self.damaged = damaged;
        self
    }

    /// With [`damaged_in_a_row`](Self::damaged_in_a_row) set.
    #[must_use]
    pub const fn with_damaged_in_a_row(mut self, damaged_in_a_row: Option<usize>) -> Self {
        self.damaged_in_a_row = damaged_in_a_row;
        self
    }

    /// With [`give_up`](Self::give_up) set.
    #[must_use]
    pub const fn with_give_up(mut self, give_up: GiveUp) -> Self {
        self.give_up = give_up;
        self
    }

    /// With [`no_ack_damaged`](Self::no_ack_damaged) set.
    #[must_use]
    pub const fn with_no_ack_damaged(mut self, no_ack_damaged: NoAckDamaged) -> Self {
        self.no_ack_damaged = no_ack_damaged;
        self
    }

    /// With [`too_long`](Self::too_long) set.
    #[must_use]
    pub const fn with_too_long(mut self, too_long: TooLong) -> Self {
        self.too_long = too_long;
        self
    }

    /// With [`notifications`](Self::notifications) set.
    #[must_use]
    pub const fn with_notifications(mut self, notifications: bool) -> Self {
        self.notifications = notifications;
        self
    }
}

/// Which packet a `-` asks for. Either way a `-` read before a packet was
/// sent is about an earlier one, and does not ask for it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nack {
    /// The packet whose acknowledgment is awaited: once its `+` or its
    /// reply came, a `-` asks for nothing.
    Awaited,
    /// The last packet sent, acknowledged or not: a server's rule, as a
    /// client sends `-` when a reply outlasts its timeout.
    LastSent,
}

/// Which damaged frames are answered `-` in acknowledgment mode.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damaged {
    /// Every one: a wrong checksum, malformed checksum digits or runs, a
    /// notification's too.
    Any,
    /// A packet whose checksum is wrong. A notification whose checksum is
    /// wrong is dropped, and a frame whose checksum digits or runs are
    /// malformed is [`LinkError::Malformed`], in either mode.
    Checksum,
}

/// What a packet of the peer's is while the acknowledgment of the packet
/// sent is awaited.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EarlyReply {
    /// The reply, its `+` lost: the acknowledgment, and kept.
    Ack,
    /// An old reply, whose `+` was lost before the packet sent: answered
    /// `+` and dropped, damaged or not, and the acknowledgment still
    /// awaited.
    Drop,
}

/// How a row of damaged frames ends once [`Policy::damaged_in_a_row`]
/// were answered `-`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GiveUp {
    /// The next damaged frame is [`LinkError::Damaged`], unanswered.
    Unanswered,
    /// The last frame answered `-` is answered `+` too, so the peer sends
    /// it no more, and is [`LinkError::Damaged`].
    Acknowledged,
}

/// What a damaged frame is after `QStartNoAckMode`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAckDamaged {
    /// [`LinkError::DamagedNoAck`].
    Fail,
    /// A packet whose checksum is wrong is taken as sent, as nothing can
    /// ask for it again; other damaged frames are dropped.
    TakeBody,
}

/// What a packet past the limit is.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TooLong {
    /// Answered `+` (it arrived whole, and sending it again would not
    /// shorten it), then [`LinkError::TooLong`].
    AckThenFail,
    /// [`LinkError::TooLong`], not answered.
    Fail,
    /// Answered `-`, then [`LinkError::TooLong`]: the peer may send it
    /// again, which will be as long.
    NackThenFail,
    /// A damaged frame, as [`Policy::damaged`] and
    /// [`Policy::no_ack_damaged`] say.
    Damaged,
}

/// What the peer's bytes brought.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A packet: its body, runs expanded. Answered `+` in acknowledgment
    /// mode.
    Packet(Vec<u8>),
    /// A notification, if [`Policy::notifications`]: its body.
    Notification(Vec<u8>),
    /// The interrupt byte.
    Interrupt,
    /// The packet sent was acknowledged: `+`, or a frame of the peer's in
    /// its place (its reply, which follows as its own event).
    Acked,
    /// The policy gave up.
    Failed(LinkError),
}

/// Why a link gave up.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The peer answered `-` to a packet more times than
    /// [`Policy::resends`] allows.
    Refused {
        /// The `-`s it sent.
        times: usize,
    },
    /// More damaged frames came in a row than
    /// [`Policy::damaged_in_a_row`] allows.
    Damaged {
        /// The last one's damage.
        corruption: Corruption,
        /// The damaged frames in the row.
        times: usize,
    },
    /// A damaged frame came after `QStartNoAckMode`
    /// ([`NoAckDamaged::Fail`]).
    DamagedNoAck(Corruption),
    /// A frame's checksum digits or runs were malformed
    /// ([`Damaged::Checksum`]).
    Malformed(Corruption),
    /// A packet came past the limit ([`TooLong::AckThenFail`],
    /// [`TooLong::Fail`], [`TooLong::NackThenFail`]).
    TooLong {
        /// The limit it was read under.
        limit: usize,
    },
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { times } => write!(f, "packet refused {times} times"),
            Self::Damaged { corruption, times } => {
                write!(f, "{times} damaged frames in a row, the last: {corruption}")
            }
            Self::DamagedNoAck(corruption) => {
                write!(f, "damaged frame in no-ack mode: {corruption}")
            }
            Self::Malformed(corruption) => write!(f, "malformed frame: {corruption}"),
            Self::TooLong { limit } => write!(f, "packet longer than {limit} bytes"),
        }
    }
}

impl core::error::Error for LinkError {}

/// One side of a connection: the decoder, the mode, the last packet sent
/// and the counts the [`Policy`] bounds.
#[derive(Clone, Debug)]
pub struct Link {
    decoder: Decoder,
    policy: Policy,
    no_ack: bool,
    /// The packet sent awaits its acknowledgment.
    awaiting: bool,
    /// The last packet sent, framed, for a `-` to ask for again; empty
    /// when none can be.
    last: Vec<u8>,
    /// The `-`s answered by resending the last packet sent.
    refused: usize,
    /// The damaged frames in a row.
    damaged: usize,
}

impl Link {
    /// A link in acknowledgment mode keeping bodies of up to `limit` bytes
    /// ([`Decoder::with_limit`]).
    pub fn new(limit: usize, policy: Policy) -> Self {
        Self {
            decoder: Decoder::with_limit(limit),
            policy,
            no_ack: false,
            awaiting: false,
            last: Vec::new(),
            refused: 0,
            damaged: 0,
        }
    }

    /// The longest body kept of the frames to come.
    pub fn limit(&self) -> usize {
        self.decoder.limit()
    }

    /// Sets the longest body kept from the next frame on
    /// ([`Decoder::set_limit`]).
    pub fn set_limit(&mut self, limit: usize) {
        self.decoder.set_limit(limit);
    }

    /// The policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Whether neither side acknowledges (after `QStartNoAckMode`).
    pub fn no_ack(&self) -> bool {
        self.no_ack
    }

    /// Whether the packet sent awaits its acknowledgment.
    pub fn awaiting_ack(&self) -> bool {
        self.awaiting
    }

    /// Stops acknowledging, from the next frame on: a client calls it once
    /// `QStartNoAckMode` is answered `OK` (that `OK` was acknowledged as
    /// it came), a server once it sent that `OK`.
    pub fn start_no_ack(&mut self) {
        self.no_ack = true;
        self.awaiting = false;
        self.last.clear();
        self.refused = 0;
        self.damaged = 0;
    }

    /// Appends `body` to `out` as a packet ([`frame::write_packet`]); in
    /// acknowledgment mode, keeps it for a `-` to ask for again and awaits
    /// its acknowledgment. A `-` read before is about an earlier packet,
    /// and does not ask for this one.
    pub fn send(&mut self, body: &[u8], out: &mut Vec<u8>) {
        frame::write_packet(out, body);
        self.refused = 0;
        self.damaged = 0;
        self.last.clear();
        if !self.no_ack {
            frame::write_packet(&mut self.last, body);
            self.awaiting = true;
        }
    }

    /// Stops awaiting the acknowledgment of the packet sent, which a `-`
    /// then no longer asks for under [`Nack::Awaited`]: the caller gave up
    /// on it.
    pub(crate) fn abandon(&mut self) {
        self.awaiting = false;
    }

    /// Forgets the packet sent, as if it never was: its acknowledgment is
    /// not awaited and no `-` asks for it.
    pub(crate) fn withdraw(&mut self) {
        self.awaiting = false;
        self.refused = 0;
        self.last.clear();
    }

    /// The events `bytes` brings, in order; what they ask back (`+`, `-`,
    /// the last packet again) is appended to `out` as they are taken. A
    /// frame `bytes` leaves unfinished is completed by the bytes given
    /// next. Read the iterator to its end: bytes it did not reach are not
    /// read.
    pub fn receive<'a>(
        &'a mut self,
        bytes: &'a [u8],
        out: &'a mut Vec<u8>,
    ) -> impl Iterator<Item = Event> + 'a {
        let mut bytes = bytes.iter();
        let mut pending = None;
        core::iter::from_fn(move || {
            if let Some(event) = pending.take() {
                return Some(event);
            }
            for &byte in bytes.by_ref() {
                let Some(frame) = self.decoder.push(byte) else {
                    continue;
                };
                if self.awaiting && matches!(frame, Frame::Packet(_) | Frame::Corrupt(_)) {
                    match self.policy.early_reply {
                        // The `+` was lost and the reply came.
                        EarlyReply::Ack => {
                            self.awaiting = false;
                            pending = self.take(frame, out);
                            return Some(Event::Acked);
                        }
                        // An old reply: acknowledged so that it is not
                        // sent again.
                        EarlyReply::Drop => {
                            out.push(frame::ACK);
                            continue;
                        }
                    }
                }
                if let Some(event) = self.take(frame, out) {
                    return Some(event);
                }
            }
            None
        })
    }

    /// The frames `bytes` would complete after those read so far, without
    /// reading them: whether a reply waits in a buffer, say.
    pub fn peek(&self, bytes: &[u8]) -> impl Iterator<Item = Frame> {
        let mut decoder = self.decoder.clone();
        bytes.iter().filter_map(move |&byte| decoder.push(byte))
    }

    /// What `frame` is, its answer appended to `out`.
    fn take(&mut self, frame: Frame, out: &mut Vec<u8>) -> Option<Event> {
        match frame {
            Frame::Ack => {
                let acked = self.awaiting;
                self.awaiting = false;
                acked.then_some(Event::Acked)
            }
            Frame::Nack => self.nack(out),
            Frame::Interrupt => Some(Event::Interrupt),
            Frame::Packet(body) => {
                self.damaged = 0;
                self.acknowledge(out);
                Some(Event::Packet(body))
            }
            Frame::Notification(body) => self
                .policy
                .notifications
                .then_some(Event::Notification(body)),
            Frame::Corrupt(Corruption::TooLong) => {
                let failed = Event::Failed(LinkError::TooLong {
                    limit: self.decoder.frame_limit(),
                });
                match self.policy.too_long {
                    TooLong::AckThenFail => {
                        self.damaged = 0;
                        self.acknowledge(out);
                        Some(failed)
                    }
                    TooLong::Fail => Some(failed),
                    TooLong::NackThenFail => {
                        self.damaged = 0;
                        if !self.no_ack {
                            out.push(frame::NACK);
                        }
                        Some(failed)
                    }
                    TooLong::Damaged => self.damaged(Corruption::TooLong, out),
                }
            }
            Frame::Corrupt(corruption) => self.damaged(corruption, out),
        }
    }

    /// `+`, in acknowledgment mode.
    fn acknowledge(&self, out: &mut Vec<u8>) {
        if !self.no_ack {
            out.push(frame::ACK);
        }
    }

    /// A `-`: the packet it asks for sent again, if the policy allows.
    fn nack(&mut self, out: &mut Vec<u8>) -> Option<Event> {
        let asked = match self.policy.nack {
            Nack::Awaited => self.awaiting,
            Nack::LastSent => !self.last.is_empty(),
        };
        if self.no_ack || !asked {
            return None;
        }
        self.refused = self.refused.saturating_add(1);
        if let Some(resends) = self.policy.resends
            && self.refused > resends
        {
            let times = self.refused;
            self.awaiting = false;
            self.last.clear();
            return Some(Event::Failed(LinkError::Refused { times }));
        }
        out.extend_from_slice(&self.last);
        None
    }

    /// A damaged frame: asked for again, taken, dropped or failed, as the
    /// policy says.
    fn damaged(&mut self, corruption: Corruption, out: &mut Vec<u8>) -> Option<Event> {
        if self.policy.damaged == Damaged::Checksum {
            match corruption {
                Corruption::Checksum {
                    kind: Kind::Notification,
                    ..
                } => return None,
                Corruption::Digits | Corruption::RunLength => {
                    return Some(Event::Failed(LinkError::Malformed(corruption)));
                }
                Corruption::Checksum {
                    kind: Kind::Packet, ..
                }
                | Corruption::TooLong => {}
            }
        }
        if self.no_ack {
            return match self.policy.no_ack_damaged {
                NoAckDamaged::Fail => Some(Event::Failed(LinkError::DamagedNoAck(corruption))),
                NoAckDamaged::TakeBody => match corruption {
                    Corruption::Checksum {
                        kind: Kind::Packet,
                        body,
                        ..
                    } => Some(Event::Packet(body)),
                    Corruption::Checksum {
                        kind: Kind::Notification,
                        ..
                    }
                    | Corruption::Digits
                    | Corruption::RunLength
                    | Corruption::TooLong => None,
                },
            };
        }
        self.damaged = self.damaged.saturating_add(1);
        if let Some(in_a_row) = self.policy.damaged_in_a_row {
            let times = self.damaged;
            let gives_up = match self.policy.give_up {
                GiveUp::Unanswered => times > in_a_row,
                GiveUp::Acknowledged => {
                    let last = times >= in_a_row;
                    if last {
                        if times == in_a_row {
                            out.push(frame::NACK);
                        }
                        out.push(frame::ACK);
                    }
                    last
                }
            };
            if gives_up {
                self.damaged = 0;
                return Some(Event::Failed(LinkError::Damaged { corruption, times }));
            }
        }
        out.push(frame::NACK);
        None
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// A client giving up after three resends and on a fourth damaged
    /// packet in a row, which takes a reply before the `+` as the ack and
    /// acknowledges a packet past the limit before giving up on it.
    const CAPPED: Policy = Policy::GDB
        .with_early_reply(EarlyReply::Ack)
        .with_give_up(GiveUp::Unanswered)
        .with_no_ack_damaged(NoAckDamaged::Fail)
        .with_notifications(false);

    /// A client resending for ever, asking again only for a wrong
    /// checksum.
    const PATIENT: Policy = Policy::GDBSERVER.with_too_long(TooLong::Fail);

    /// A server resending its last packet on any `-` after it, taking a
    /// damaged body in no-ack mode.
    const SERVER: Policy = Policy::GDBSERVER
        .with_nack(Nack::LastSent)
        .with_damaged(Damaged::Any)
        .with_no_ack_damaged(NoAckDamaged::TakeBody)
        .with_too_long(TooLong::Damaged);

    const LIMIT: usize = 16;

    fn link(policy: Policy, no_ack: bool) -> Link {
        let mut link = Link::new(LIMIT, policy);
        if no_ack {
            link.start_no_ack();
        }
        link
    }

    /// The events `bytes` brings and what the link writes back.
    fn receive(link: &mut Link, bytes: &[u8]) -> (Vec<Event>, Vec<u8>) {
        let mut out = Vec::new();
        let events = link.receive(bytes, &mut out).collect();
        (events, out)
    }

    fn sent(link: &mut Link, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        link.send(body, &mut out);
        out
    }

    fn packet(body: &[u8]) -> Event {
        Event::Packet(body.to_vec())
    }

    fn failed(error: LinkError) -> Event {
        Event::Failed(error)
    }

    /// A packet whose checksum is wrong, and its corruption.
    const BAD_SUM: &[u8] = b"$OK#00";

    fn bad_sum() -> Corruption {
        Corruption::Checksum {
            kind: Kind::Packet,
            sent: 0,
            computed: frame::checksum(b"OK"),
            body: b"OK".to_vec(),
        }
    }

    #[test]
    fn a_packet_is_framed_kept_and_acknowledged() {
        for policy in [CAPPED, PATIENT, SERVER] {
            let mut link = link(policy, false);
            assert_eq!(sent(&mut link, b"g"), b"$g#67");
            assert!(link.awaiting_ack());
            assert_eq!(receive(&mut link, b"+"), (vec![Event::Acked], vec![]));
            assert!(!link.awaiting_ack());
            // A second `+` acknowledges nothing.
            assert_eq!(receive(&mut link, b"+"), (vec![], vec![]));
            assert_eq!(
                receive(&mut link, b"$OK#9a"),
                (vec![packet(b"OK")], b"+".to_vec())
            );
        }
    }

    #[test]
    fn resends_on_nack_stop_at_the_cap() {
        let mut link = link(CAPPED, false);
        sent(&mut link, b"g");
        assert_eq!(receive(&mut link, b"---"), (vec![], b"$g#67".repeat(3)));
        assert_eq!(
            receive(&mut link, b"-"),
            (vec![failed(LinkError::Refused { times: 4 })], vec![])
        );
        assert!(!link.awaiting_ack());
        // A new packet starts its own count.
        sent(&mut link, b"g");
        assert_eq!(receive(&mut link, b"---+").1, b"$g#67".repeat(3));
    }

    #[test]
    fn resends_on_nack_for_ever_without_a_cap() {
        let mut link = link(PATIENT, false);
        sent(&mut link, b"g");
        assert_eq!(receive(&mut link, &[b'-'; 100]).1, b"$g#67".repeat(100));
        assert_eq!(receive(&mut link, b"+").0, [Event::Acked]);
    }

    #[test]
    fn a_client_resends_only_while_awaiting_the_ack() {
        for policy in [CAPPED, PATIENT] {
            let mut link = link(policy, false);
            // Nothing sent yet.
            assert_eq!(receive(&mut link, b"-"), (vec![], vec![]));
            sent(&mut link, b"g");
            assert_eq!(receive(&mut link, b"+-"), (vec![Event::Acked], vec![]));
            sent(&mut link, b"g");
            let (events, out) = receive(&mut link, b"$OK#9a-");
            assert_eq!(events, [Event::Acked, packet(b"OK")]);
            assert_eq!(out, b"+");
        }
    }

    #[test]
    fn a_server_resends_the_last_packet_on_any_nack_after_it() {
        let mut link = link(SERVER, false);
        // A `-` before anything was sent asks for nothing.
        assert_eq!(receive(&mut link, b"-"), (vec![], vec![]));
        sent(&mut link, b"OK");
        // Acknowledged or not, the last packet is sent again, as often as
        // asked.
        assert_eq!(
            receive(&mut link, b"+--"),
            (vec![Event::Acked], b"$OK#9a".repeat(2))
        );
        // A `-` read before the next packet went out was about this one.
        assert_eq!(receive(&mut link, b"-").1, b"$OK#9a");
        sent(&mut link, b"S05");
        assert_eq!(receive(&mut link, b"-").1, b"$S05#b8");
    }

    #[test]
    fn nacks_ask_for_nothing_without_acknowledgments() {
        for policy in [CAPPED, PATIENT, SERVER] {
            let mut link = link(policy, true);
            assert_eq!(sent(&mut link, b"g"), b"$g#67");
            assert!(!link.awaiting_ack());
            assert_eq!(receive(&mut link, b"-+-"), (vec![], vec![]));
        }
    }

    #[test]
    fn damaged_packets_are_asked_for_again_three_times_in_a_row() {
        let mut link = link(CAPPED, false);
        // Every kind of damage, a notification's too.
        assert_eq!(
            receive(&mut link, b"$OK#00$OK#zz%Stop#00"),
            (vec![], b"---".to_vec())
        );
        assert_eq!(
            receive(&mut link, BAD_SUM),
            (
                vec![failed(LinkError::Damaged {
                    corruption: bad_sum(),
                    times: 4
                })],
                vec![]
            )
        );
        // A packet that reads ends the row.
        let (events, out) = receive(&mut link, b"$OK#00$OK#00$OK#9a$OK#00$OK#00$OK#00");
        assert_eq!(events, [packet(b"OK")]);
        assert_eq!(out, b"--+---");
    }

    #[test]
    fn damaged_checksums_are_asked_for_again_for_ever_and_malformed_frames_fail() {
        let mut link = link(PATIENT, false);
        assert_eq!(
            receive(&mut link, &BAD_SUM.repeat(50)),
            (vec![], vec![b'-'; 50])
        );
        // A damaged notification is dropped.
        assert_eq!(receive(&mut link, b"%Stop#00"), (vec![], vec![]));
        assert_eq!(
            receive(&mut link, b"$OK#zz$*!#00"),
            (
                vec![
                    failed(LinkError::Malformed(Corruption::Digits)),
                    failed(LinkError::Malformed(Corruption::RunLength))
                ],
                vec![]
            )
        );
    }

    #[test]
    fn a_server_asks_for_every_damaged_frame_again() {
        let mut link = link(SERVER, false);
        let mut bytes = BAD_SUM.repeat(50);
        bytes.extend_from_slice(b"$OK#zz$*!#00%Stop#00");
        assert_eq!(receive(&mut link, &bytes), (vec![], vec![b'-'; 53]));
    }

    #[test]
    fn damaged_frames_without_acknowledgments_fail() {
        let mut link = link(CAPPED, true);
        assert_eq!(
            receive(&mut link, b"$OK#00$OK#zz%Stop#00"),
            (
                vec![
                    failed(LinkError::DamagedNoAck(bad_sum())),
                    failed(LinkError::DamagedNoAck(Corruption::Digits)),
                    failed(LinkError::DamagedNoAck(Corruption::Checksum {
                        kind: Kind::Notification,
                        sent: 0,
                        computed: frame::checksum(b"Stop"),
                        body: b"Stop".to_vec(),
                    })),
                ],
                vec![]
            )
        );
        let mut link = Link::new(LIMIT, PATIENT);
        link.start_no_ack();
        assert_eq!(
            receive(&mut link, b"$OK#00%Stop#00$OK#zz"),
            (
                vec![
                    failed(LinkError::DamagedNoAck(bad_sum())),
                    failed(LinkError::Malformed(Corruption::Digits)),
                ],
                vec![]
            )
        );
    }

    #[test]
    fn a_server_without_acknowledgments_takes_a_damaged_body_as_sent() {
        let mut link = link(SERVER, true);
        assert_eq!(
            receive(&mut link, b"$OK#00$OK#zz%Stop#00$*!#00"),
            (vec![packet(b"OK")], vec![])
        );
    }

    #[test]
    fn a_packet_past_the_limit_is_as_the_policy_says() {
        let long = b"$aaaaaaaaaaaaaaaaaaaaaa#00";
        let too_long = || vec![failed(LinkError::TooLong { limit: LIMIT })];
        for (policy, no_ack, events, out) in [
            (CAPPED, false, too_long(), &b"+"[..]),
            (CAPPED, true, too_long(), b""),
            (PATIENT, false, too_long(), b""),
            (PATIENT, true, too_long(), b""),
            (SERVER, false, vec![], b"-"),
            (SERVER, true, vec![], b""),
            (Policy::GDBSERVER, false, too_long(), b"-"),
            (Policy::GDBSERVER, true, too_long(), b""),
        ] {
            let mut link = link(policy, no_ack);
            assert_eq!(
                receive(&mut link, long),
                (events, out.to_vec()),
                "{policy:?}, no-ack {no_ack}"
            );
        }
    }

    #[test]
    fn gdb_takes_a_packet_before_the_ack_for_an_old_reply() {
        let mut link = link(Policy::GDB, false);
        sent(&mut link, b"g");
        // Answered `+` and dropped, whole or damaged; the `+` still
        // awaited, and a `-` still asking for the packet.
        assert_eq!(receive(&mut link, b"$OK#9a"), (vec![], b"+".to_vec()));
        assert_eq!(receive(&mut link, BAD_SUM), (vec![], b"+".to_vec()));
        assert!(link.awaiting_ack());
        assert_eq!(receive(&mut link, b"-").1, b"$g#67");
        assert_eq!(
            receive(&mut link, b"+$00#60"),
            (vec![Event::Acked, packet(b"00")], b"+".to_vec())
        );
    }

    #[test]
    fn gdb_answers_the_third_damaged_frame_in_a_row_with_a_plus_and_gives_up() {
        let mut link = link(Policy::GDB, false);
        assert_eq!(
            receive(&mut link, &BAD_SUM.repeat(3)),
            (
                vec![failed(LinkError::Damaged {
                    corruption: bad_sum(),
                    times: 3
                })],
                b"---+".to_vec()
            )
        );
        // The next row starts over.
        assert_eq!(receive(&mut link, BAD_SUM), (vec![], b"-".to_vec()));
        // Answered `-` none of the times, the first damaged frame is
        // answered `+` and gives up.
        let mut link = Link::new(LIMIT, Policy::GDB.with_damaged_in_a_row(Some(0)));
        assert_eq!(
            receive(&mut link, BAD_SUM),
            (
                vec![failed(LinkError::Damaged {
                    corruption: bad_sum(),
                    times: 1
                })],
                b"+".to_vec()
            )
        );
    }

    #[test]
    fn gdb_takes_a_damaged_body_and_gdbserver_fails_without_acknowledgments() {
        let mut link = link(Policy::GDB, true);
        assert_eq!(receive(&mut link, BAD_SUM), (vec![packet(b"OK")], vec![]));
        let mut link = Link::new(LIMIT, Policy::GDBSERVER);
        link.start_no_ack();
        assert_eq!(
            receive(&mut link, BAD_SUM),
            (vec![failed(LinkError::DamagedNoAck(bad_sum()))], vec![])
        );
    }

    #[test]
    fn a_reply_before_the_ack_is_the_ack() {
        for policy in [CAPPED, PATIENT, SERVER] {
            let mut link = link(policy, false);
            sent(&mut link, b"g");
            assert_eq!(
                receive(&mut link, b"$OK#9a"),
                (vec![Event::Acked, packet(b"OK")], b"+".to_vec())
            );
            // Damaged, it is still the ack, and asked for again.
            sent(&mut link, b"g");
            let (events, out) = receive(&mut link, BAD_SUM);
            assert_eq!(events, [Event::Acked]);
            assert_eq!(out, b"-");
            // A notification or the interrupt byte is not.
            sent(&mut link, b"g");
            assert_eq!(
                receive(&mut link, b"%Stop:T05#99\x03"),
                (vec![Event::Interrupt], vec![])
            );
            assert!(link.awaiting_ack());
        }
    }

    #[test]
    fn notifications_are_dropped_or_given_unacknowledged() {
        for policy in [CAPPED, PATIENT, SERVER] {
            let mut link = link(policy, false);
            assert_eq!(receive(&mut link, b"%Stop:T05#99"), (vec![], vec![]));
            let mut link = Link::new(
                LIMIT,
                Policy {
                    notifications: true,
                    ..policy
                },
            );
            assert_eq!(
                receive(&mut link, b"%Stop:T05#99"),
                (vec![Event::Notification(b"Stop:T05".to_vec())], vec![])
            );
        }
    }

    #[test]
    fn no_ack_mode_starts_after_the_ok_is_acknowledged() {
        let mut link = link(CAPPED, false);
        sent(&mut link, b"QStartNoAckMode");
        assert_eq!(
            receive(&mut link, b"+$OK#9a"),
            (vec![Event::Acked, packet(b"OK")], b"+".to_vec())
        );
        link.start_no_ack();
        assert!(link.no_ack());
        assert_eq!(sent(&mut link, b"?"), b"$?#3f");
        assert_eq!(
            receive(&mut link, b"$S05#b8"),
            (vec![packet(b"S05")], vec![])
        );
    }

    #[test]
    fn peeking_reads_nothing() {
        let mut link = link(CAPPED, false);
        assert_eq!(receive(&mut link, b"$O").0, []);
        assert_eq!(
            link.peek(b"K#9a").collect::<Vec<_>>(),
            [Frame::Packet(b"OK".to_vec())]
        );
        assert_eq!(
            receive(&mut link, b"K#9a"),
            (vec![packet(b"OK")], b"+".to_vec())
        );
    }

    #[test]
    fn the_limit_changes_from_the_next_frame() {
        let mut link = link(PATIENT, false);
        assert_eq!(receive(&mut link, b"$OKOK").0, []);
        link.set_limit(2);
        assert_eq!(link.limit(), 2);
        assert_eq!(
            receive(&mut link, b"#34$OKO#e9"),
            (
                vec![packet(b"OKOK"), failed(LinkError::TooLong { limit: 2 })],
                b"+".to_vec()
            )
        );
        // The limit a packet failed is the one it was read under.
        assert_eq!(receive(&mut link, b"$OKO").0, []);
        link.set_limit(LIMIT);
        assert_eq!(
            receive(&mut link, b"#e9").0,
            [failed(LinkError::TooLong { limit: 2 })]
        );
    }
}
