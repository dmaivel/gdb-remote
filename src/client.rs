//! A client's exchange over a [`Link`], without I/O: one request at a
//! time, none while the target runs, each reply told from console output
//! and from the replies owed to requests that timed out.
//!
//! All-stop mode: a request is answered before the next is sent, and a
//! request that resumes the target (`c`, `s`, `vCont`, `C`, `S`, `bc`,
//! `bs`) is answered by the stop that ends the run. While the target runs
//! the client sends nothing but the interrupt byte
//! ([`INTERRUPT`](crate::frame::INTERRUPT)), which the caller writes
//! itself, from whichever thread it likes; the stop it brings is read as
//! any other.

use alloc::vec::Vec;
use core::fmt;

use crate::Request;
use crate::frame::{Corruption, Frame, Kind};
use crate::link::{Event, Link, LinkError};
use crate::reply::Status;
use crate::stop::StopReply;

/// Why the client did not send a request.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Busy {
    /// The target runs: until its stop, only the interrupt byte may be
    /// sent.
    Running,
    /// The reply to an earlier request has not come.
    Awaiting,
    /// [`Client::request`] was given a request that resumes the target, or
    /// [`Client::resume`] one that does not.
    Misuse,
}

impl fmt::Display for Busy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Running => "the target runs",
            Self::Awaiting => "a reply is awaited",
            Self::Misuse => "the request does not suit the call",
        })
    }
}

impl core::error::Error for Busy {}

/// What the server's bytes brought a client.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientEvent {
    /// The awaited request's reply. Or, while the target runs, an error or
    /// the empty reply answering the request that resumed it, which the
    /// target did not: it is stopped.
    Reply(Vec<u8>),
    /// The stop reply that ended the run (`T`, `S`, `W`, `X`, `w`, `N`).
    Stop(Vec<u8>),
    /// Console output (`O`), decoded: before a reply, unless the request
    /// does not take output ([`Request::takes_output`]), or while the
    /// target runs.
    Output(Vec<u8>),
    /// A packet, while the target runs, that is neither a stop reply nor
    /// output nor an error (a `F` file-I/O request, say). The target still
    /// runs.
    NotAStop(Vec<u8>),
    /// A packet when no reply is awaited and the target does not run.
    Unrequested(Vec<u8>),
    /// A notification, if the link's policy gives them.
    Notification(Vec<u8>),
    /// The request or resume sent was acknowledged.
    Acked,
    /// The link gave up. A request the server refused
    /// ([`LinkError::Refused`]) is not awaited, a resume it refused leaves
    /// the target stopped; a reply that failed is no longer awaited; a
    /// failure while the target runs leaves it running.
    Failed(LinkError),
}

/// Where the exchange is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The target is stopped and no reply is awaited.
    Idle,
    /// A request's reply is awaited; whether console output before it is
    /// output.
    Awaiting { output: bool },
    /// The target runs.
    Running,
}

/// A client's side of an all-stop exchange.
#[derive(Clone, Debug)]
pub struct Client {
    link: Link,
    state: State,
    /// Replies still owed to requests that timed out after the server
    /// acknowledged them: the next ones that come are theirs, and dropped.
    stale: usize,
    /// The body of the request being sent.
    body: Vec<u8>,
}

impl Client {
    /// A client over `link`, the target stopped.
    pub fn new(link: Link) -> Self {
        Self {
            link,
            state: State::Idle,
            stale: 0,
            body: Vec::new(),
        }
    }

    /// The link.
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// The link, to change its limit or start no-ack mode.
    pub fn link_mut(&mut self) -> &mut Link {
        &mut self.link
    }

    /// Whether the target runs: resumed, and its stop not yet come.
    pub fn is_running(&self) -> bool {
        self.state == State::Running
    }

    /// Whether a request's reply is awaited.
    pub fn is_awaiting(&self) -> bool {
        matches!(self.state, State::Awaiting { .. })
    }

    /// Replies owed to requests that timed out, which are dropped when
    /// they come.
    pub fn stale(&self) -> usize {
        self.stale
    }

    /// Appends `request` to `out` as a packet, and awaits its reply.
    ///
    /// # Errors
    ///
    /// [`Busy::Running`] while the target runs, [`Busy::Awaiting`] while
    /// an earlier reply is awaited, [`Busy::Misuse`] for a request that
    /// resumes the target ([`Self::resume`]).
    pub fn request(&mut self, request: &Request<'_>, out: &mut Vec<u8>) -> Result<(), Busy> {
        self.ready()?;
        if request.resumes() {
            return Err(Busy::Misuse);
        }
        self.send(request, out);
        self.state = State::Awaiting {
            output: request.takes_output(),
        };
        Ok(())
    }

    /// Appends `request`, which resumes the target (`c`, `s`, `vCont`, `C`,
    /// `S`, `bc`, `bs`), to `out` as a packet. The target runs until the
    /// stop that answers it ([`ClientEvent::Stop`]).
    ///
    /// # Errors
    ///
    /// [`Busy::Running`] while the target runs, [`Busy::Awaiting`] while a
    /// reply is awaited, [`Busy::Misuse`] for a request that does not
    /// resume the target ([`Self::request`]).
    pub fn resume(&mut self, request: &Request<'_>, out: &mut Vec<u8>) -> Result<(), Busy> {
        self.ready()?;
        if !request.resumes() {
            return Err(Busy::Misuse);
        }
        self.send(request, out);
        self.state = State::Running;
        Ok(())
    }

    /// Takes back the request or resume last sent, as if it was never
    /// sent, for bytes that did not reach the server (a write that failed,
    /// a connection lost): no reply is owed for it, its acknowledgment is
    /// not awaited and a `-` does not ask for it; a resume taken back
    /// leaves the target stopped. Replies owed to requests that timed out
    /// before stay owed. Else, nothing changes.
    pub fn cancel(&mut self) {
        match self.state {
            State::Awaiting { .. } | State::Running => {
                self.state = State::Idle;
                self.link.withdraw();
            }
            State::Idle => {}
        }
    }

    /// The caller stopped waiting. For a request the server acknowledged
    /// (or any, in no-ack mode), its reply is owed, and dropped when it
    /// comes; one it did not acknowledge is owed nothing, and a resume it
    /// did not acknowledge leaves the target stopped. Else, nothing
    /// changes: a target that runs goes on running.
    pub fn timed_out(&mut self) {
        let unacknowledged = self.link.awaiting_ack();
        match self.state {
            State::Awaiting { .. } => {
                if !unacknowledged {
                    self.stale = self.stale.saturating_add(1);
                }
                self.state = State::Idle;
            }
            State::Running if unacknowledged => self.state = State::Idle,
            State::Running | State::Idle => return,
        }
        self.link.abandon();
    }

    /// Sets whether the target runs, for a caller that reads a run
    /// otherwise: one taking any packet answering a resume
    /// ([`ClientEvent::NotAStop`]) as its end, one taking an error
    /// answering it as the target running still, or one that learnt it
    /// from elsewhere.
    ///
    /// # Errors
    ///
    /// [`Busy::Awaiting`] while a reply is awaited.
    pub fn set_running(&mut self, running: bool) -> Result<(), Busy> {
        if self.is_awaiting() {
            return Err(Busy::Awaiting);
        }
        self.state = if running { State::Running } else { State::Idle };
        Ok(())
    }

    /// The events `bytes` brings, in order; what they ask back is appended
    /// to `out` ([`Link::receive`]). Read the iterator to its end: bytes it
    /// did not reach are not read.
    pub fn receive<'a>(
        &'a mut self,
        bytes: &'a [u8],
        out: &'a mut Vec<u8>,
    ) -> impl Iterator<Item = ClientEvent> + 'a {
        let state = &mut self.state;
        let owed = &mut self.stale;
        let mut events = self.link.receive(bytes, out);
        core::iter::from_fn(move || {
            loop {
                let event = match events.next()? {
                    Event::Packet(body) => packet(state, owed, body),
                    Event::Notification(body) => Some(ClientEvent::Notification(body)),
                    Event::Interrupt => None,
                    Event::Acked => Some(ClientEvent::Acked),
                    Event::Failed(error) => {
                        *state = match (*state, &error) {
                            (State::Running, LinkError::Refused { .. })
                            | (State::Awaiting { .. } | State::Idle, _) => State::Idle,
                            (State::Running, _) => State::Running,
                        };
                        Some(ClientEvent::Failed(error))
                    }
                };
                if event.is_some() {
                    return event;
                }
            }
        })
    }

    /// While the target runs, whether `buffered`, bytes read and not yet
    /// given to [`Self::receive`], hold the stop that ends the run, past
    /// acknowledgments, console output and replies owed to requests that
    /// timed out: `Some(true)` at a stop reply (one whose checksum is
    /// wrong too, as it will come again), `Some(false)` at any other
    /// packet, `None` if they end before either. `Some(false)` when the
    /// target does not run.
    pub fn stop_pending(&self, buffered: &[u8]) -> Option<bool> {
        if !self.is_running() {
            return Some(false);
        }
        let mut stale = self.stale;
        for frame in self.link.peek(buffered) {
            let body = match frame {
                Frame::Packet(body)
                | Frame::Corrupt(Corruption::Checksum {
                    kind: Kind::Packet,
                    body,
                    ..
                }) => body,
                Frame::Corrupt(
                    Corruption::Digits | Corruption::RunLength | Corruption::TooLong,
                ) => {
                    return Some(false);
                }
                Frame::Ack
                | Frame::Nack
                | Frame::Interrupt
                | Frame::Notification(_)
                | Frame::Corrupt(Corruption::Checksum {
                    kind: Kind::Notification,
                    ..
                }) => continue,
            };
            let stop = match StopReply::parse(&body) {
                Ok(StopReply::Output(_)) => continue,
                Ok(_) => true,
                Err(_) => false,
            };
            if stale > 0 {
                stale -= 1;
            } else {
                return Some(stop);
            }
        }
        None
    }

    fn ready(&self) -> Result<(), Busy> {
        match self.state {
            State::Idle => Ok(()),
            State::Awaiting { .. } => Err(Busy::Awaiting),
            State::Running => Err(Busy::Running),
        }
    }

    fn send(&mut self, request: &Request<'_>, out: &mut Vec<u8>) {
        self.body.clear();
        request.write(&mut self.body);
        self.link.send(&self.body, out);
    }
}

/// What a packet `body` is to a client in `state`, owing `owed` replies.
fn packet(state: &mut State, owed: &mut usize, body: Vec<u8>) -> Option<ClientEvent> {
    let output = match *state {
        State::Awaiting { output } => output,
        State::Idle | State::Running => true,
    };
    if output
        && body.first() == Some(&b'O')
        && let Ok(StopReply::Output(data)) = StopReply::parse(&body)
    {
        return Some(ClientEvent::Output(data));
    }
    if *owed > 0 {
        *owed -= 1;
        return None;
    }
    Some(match *state {
        State::Idle => ClientEvent::Unrequested(body),
        State::Awaiting { .. } => {
            *state = State::Idle;
            ClientEvent::Reply(body)
        }
        State::Running => {
            if StopReply::parse(&body).is_ok() {
                *state = State::Idle;
                ClientEvent::Stop(body)
            } else if matches!(
                Status::parse(&body),
                Some(Status::Error(_) | Status::Unsupported)
            ) {
                *state = State::Idle;
                ClientEvent::Reply(body)
            } else {
                ClientEvent::NotAStop(body)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::frame::{self, write_packet};
    use crate::link::{EarlyReply, GiveUp, NoAckDamaged, Policy};

    const POLICY: Policy = Policy::GDB
        .with_early_reply(EarlyReply::Ack)
        .with_give_up(GiveUp::Unanswered)
        .with_no_ack_damaged(NoAckDamaged::Fail)
        .with_notifications(false);

    fn client() -> Client {
        Client::new(Link::new(frame::DEFAULT_LIMIT, POLICY))
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_packet(&mut out, body);
        out
    }

    /// The events `bytes` brings, and what the client writes back.
    fn receive(client: &mut Client, bytes: &[u8]) -> (Vec<ClientEvent>, Vec<u8>) {
        let mut out = Vec::new();
        let events = client.receive(bytes, &mut out).collect();
        (events, out)
    }

    fn request(client: &mut Client, request: &Request<'_>) -> Result<Vec<u8>, Busy> {
        let mut out = Vec::new();
        client.request(request, &mut out).map(|()| out)
    }

    fn resume(client: &mut Client, request: &Request<'_>) -> Result<Vec<u8>, Busy> {
        let mut out = Vec::new();
        client.resume(request, &mut out).map(|()| out)
    }

    fn reply(body: &[u8]) -> ClientEvent {
        ClientEvent::Reply(body.to_vec())
    }

    /// `O` and `text` in hexadecimal, framed.
    fn output(text: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        StopReply::Output(text.to_vec()).write(&mut body);
        framed(&body)
    }

    #[test]
    fn one_request_at_a_time() {
        let mut client = client();
        assert_eq!(
            request(&mut client, &Request::ReadRegisters),
            Ok(framed(b"g"))
        );
        assert!(client.is_awaiting());
        assert_eq!(
            request(&mut client, &Request::ReadRegisters),
            Err(Busy::Awaiting)
        );
        assert_eq!(
            resume(&mut client, &Request::Continue(None)),
            Err(Busy::Awaiting)
        );
        assert_eq!(
            receive(&mut client, b"+$OK#9a"),
            (vec![ClientEvent::Acked, reply(b"OK")], b"+".to_vec())
        );
        assert!(!client.is_awaiting());
        assert_eq!(request(&mut client, &Request::HaltReason), Ok(framed(b"?")));
    }

    #[test]
    fn requests_and_resumes_are_told_apart() {
        let mut client = client();
        assert_eq!(
            request(&mut client, &Request::Step(None)),
            Err(Busy::Misuse)
        );
        assert_eq!(
            resume(&mut client, &Request::ReadRegisters),
            Err(Busy::Misuse)
        );
        assert!(!client.is_awaiting() && !client.is_running());
    }

    #[test]
    fn a_resume_is_answered_by_the_stop() {
        for (resumed, body) in [
            (Request::Continue(None), &b"c"[..]),
            (Request::Step(Some(0x1000)), b"s1000"),
            (
                Request::ContinueSignal {
                    signal: 2,
                    address: None,
                },
                b"C02",
            ),
            (
                Request::StepSignal {
                    signal: 5,
                    address: None,
                },
                b"S05",
            ),
            (Request::ReverseContinue, b"bc"),
            (Request::ReverseStep, b"bs"),
        ] {
            let mut client = client();
            assert_eq!(resume(&mut client, &resumed), Ok(framed(body)));
            assert!(client.is_running());
            assert_eq!(
                request(&mut client, &Request::ReadRegisters),
                Err(Busy::Running)
            );
            assert_eq!(resume(&mut client, &resumed), Err(Busy::Running));
            // No reply before the stop: console output, then the stop.
            let mut bytes = b"+".to_vec();
            bytes.extend(output(b"hi\n"));
            bytes.extend(framed(b"T05thread:1;"));
            assert_eq!(
                receive(&mut client, &bytes).0,
                [
                    ClientEvent::Acked,
                    ClientEvent::Output(b"hi\n".to_vec()),
                    ClientEvent::Stop(b"T05thread:1;".to_vec())
                ]
            );
            assert!(!client.is_running());
        }
    }

    #[test]
    fn the_stop_after_the_interrupt_byte_ends_the_run() {
        let mut client = client();
        resume(&mut client, &Request::Continue(None)).unwrap();
        receive(&mut client, b"+");
        // The caller writes the interrupt byte; nothing is awaited but the
        // stop.
        assert_eq!(client.stop_pending(b""), None);
        assert_eq!(
            receive(&mut client, &framed(b"S02")).0,
            [ClientEvent::Stop(b"S02".to_vec())]
        );
        assert!(!client.is_running());
    }

    #[test]
    fn output_before_a_reply_is_output_unless_the_request_takes_none() {
        let mut client = client();
        request(&mut client, &Request::Monitor(b"help".to_vec())).unwrap();
        let mut bytes = output(b"usage\n");
        bytes.extend(framed(b"OK"));
        assert_eq!(
            receive(&mut client, &bytes).0,
            [
                ClientEvent::Acked,
                ClientEvent::Output(b"usage\n".to_vec()),
                reply(b"OK")
            ]
        );
        // `x`'s reply may begin with `O`: it is the reply.
        request(
            &mut client,
            &Request::ReadMemoryBinary {
                address: 0,
                length: 2,
            },
        )
        .unwrap();
        assert_eq!(
            receive(&mut client, &framed(b"O4")).0,
            [ClientEvent::Acked, reply(b"O4")]
        );
    }

    #[test]
    fn the_reply_to_a_request_that_timed_out_is_dropped_when_it_comes() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        receive(&mut client, b"+");
        client.timed_out();
        assert_eq!(client.stale(), 1);
        assert!(!client.is_awaiting());
        request(&mut client, &Request::CurrentThread).unwrap();
        // The late reply, output, then the reply to `qC`.
        let mut bytes = framed(b"00112233");
        bytes.extend(output(b"late\n"));
        bytes.extend(b"+");
        bytes.extend(framed(b"QC1"));
        assert_eq!(
            receive(&mut client, &bytes).0,
            [
                ClientEvent::Acked,
                ClientEvent::Output(b"late\n".to_vec()),
                reply(b"QC1")
            ]
        );
        assert_eq!(client.stale(), 0);
    }

    #[test]
    fn a_request_never_sent_is_taken_back() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        receive(&mut client, b"+");
        client.timed_out();
        request(&mut client, &Request::CurrentThread).unwrap();
        client.cancel();
        // Nothing awaited, nothing owed but the reply that timed out, and
        // a `-` asks for nothing.
        assert!(!client.is_awaiting());
        assert_eq!(client.stale(), 1);
        assert_eq!(receive(&mut client, b"-"), (vec![], vec![]));
        assert_eq!(
            request(&mut client, &Request::CurrentThread),
            Ok(framed(b"qC"))
        );
        client.cancel();
        // A resume taken back leaves the target stopped.
        resume(&mut client, &Request::Continue(None)).unwrap();
        client.cancel();
        assert!(!client.is_running());
        assert_eq!(receive(&mut client, b"-"), (vec![], vec![]));
        // The reply owed is dropped, the next is unrequested.
        let mut bytes = framed(b"00");
        bytes.extend(framed(b"OK"));
        assert_eq!(
            receive(&mut client, &bytes).0,
            [ClientEvent::Unrequested(b"OK".to_vec())]
        );
    }

    #[test]
    fn a_request_never_acknowledged_is_owed_nothing() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        client.timed_out();
        assert_eq!(client.stale(), 0);
        // A `-` for it asks for nothing any more.
        assert_eq!(receive(&mut client, b"-"), (vec![], vec![]));
        // A resume never acknowledged leaves the target stopped.
        resume(&mut client, &Request::Continue(None)).unwrap();
        client.timed_out();
        assert!(!client.is_running());
        // One acknowledged goes on running.
        resume(&mut client, &Request::Continue(None)).unwrap();
        receive(&mut client, b"+");
        client.timed_out();
        assert!(client.is_running());
        assert_eq!(client.stale(), 0);
    }

    #[test]
    fn an_error_answering_a_resume_leaves_the_target_stopped() {
        for body in [&b"E01"[..], b"E.no", b""] {
            let mut client = client();
            resume(&mut client, &Request::Continue(None)).unwrap();
            assert_eq!(
                receive(&mut client, &framed(body)).0,
                [ClientEvent::Acked, reply(body)]
            );
            assert!(!client.is_running());
        }
    }

    #[test]
    fn a_packet_that_is_no_stop_leaves_the_target_running() {
        let mut client = client();
        resume(&mut client, &Request::Continue(None)).unwrap();
        assert_eq!(
            receive(&mut client, &framed(b"Fopen,1234/5,0,0")).0,
            [
                ClientEvent::Acked,
                ClientEvent::NotAStop(b"Fopen,1234/5,0,0".to_vec())
            ]
        );
        assert!(client.is_running());
        // A caller taking it as the end of the run says so.
        assert_eq!(client.set_running(false), Ok(()));
        assert!(!client.is_running());
        // And a packet nobody asked for is said so.
        assert_eq!(
            receive(&mut client, &framed(b"OK")).0,
            [ClientEvent::Unrequested(b"OK".to_vec())]
        );
    }

    #[test]
    fn a_refused_resume_leaves_the_target_stopped() {
        let mut client = client();
        resume(&mut client, &Request::Continue(None)).unwrap();
        let (events, out) = receive(&mut client, b"----");
        assert_eq!(
            events,
            [ClientEvent::Failed(LinkError::Refused { times: 4 })]
        );
        assert_eq!(out, b"$c#63".repeat(3));
        assert!(!client.is_running());
    }

    #[test]
    fn a_failed_reply_is_no_longer_awaited_and_a_failed_stop_still_runs() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        let (events, _) = receive(&mut client, &b"$OK#00".repeat(4));
        assert!(matches!(
            events.last(),
            Some(ClientEvent::Failed(LinkError::Damaged { times: 4, .. }))
        ));
        assert!(!client.is_awaiting());
        resume(&mut client, &Request::Continue(None)).unwrap();
        let (events, _) = receive(&mut client, &b"$OK#00".repeat(4));
        assert!(matches!(
            events.last(),
            Some(ClientEvent::Failed(LinkError::Damaged { times: 4, .. }))
        ));
        assert!(client.is_running());
    }

    #[test]
    fn set_running_waits_for_the_awaited_reply() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        assert_eq!(client.set_running(true), Err(Busy::Awaiting));
        receive(&mut client, &framed(b"00"));
        assert_eq!(client.set_running(true), Ok(()));
        assert!(client.is_running());
    }

    #[test]
    fn a_pending_stop_is_seen_without_reading_it() {
        let mut client = client();
        assert_eq!(client.stop_pending(&framed(b"S05")), Some(false));
        resume(&mut client, &Request::Continue(None)).unwrap();
        receive(&mut client, b"+");
        let mut bytes = b"+".to_vec();
        bytes.extend(output(b"x"));
        assert_eq!(client.stop_pending(&bytes), None);
        bytes.extend(b"$S0");
        assert_eq!(client.stop_pending(&bytes), None);
        bytes.extend(b"5#b8");
        assert_eq!(client.stop_pending(&bytes), Some(true));
        // A stop whose checksum is wrong is still one.
        assert_eq!(client.stop_pending(b"$S05#00"), Some(true));
        assert_eq!(client.stop_pending(&framed(b"E01")), Some(false));
        assert_eq!(client.stop_pending(b"$S05#zz"), Some(false));
        // Nothing was read.
        assert_eq!(
            receive(&mut client, &framed(b"S05")).0,
            [ClientEvent::Stop(b"S05".to_vec())]
        );
    }

    #[test]
    fn a_pending_stop_comes_after_the_replies_owed() {
        let mut client = client();
        request(&mut client, &Request::ReadRegisters).unwrap();
        receive(&mut client, b"+");
        client.timed_out();
        resume(&mut client, &Request::Continue(None)).unwrap();
        let mut bytes = b"+".to_vec();
        bytes.extend(framed(b"S05"));
        // The first packet is the owed reply, whatever it looks like.
        assert_eq!(client.stop_pending(&bytes), None);
        bytes.extend(framed(b"S05"));
        assert_eq!(client.stop_pending(&bytes), Some(true));
    }
}
