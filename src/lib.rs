//! The GDB Remote Serial Protocol's wire format, without I/O.
//!
//! Bytes go in and frames come out; frames go in and bytes come out. The
//! crate opens no socket, starts no thread and keeps no session: a client
//! or a server owns its connection and its timing, and uses this crate for
//! what both sides must agree on byte for byte. Every packet it knows is
//! parsed and written in both directions, so a client and a server share
//! the same types. It is `no_std` with `alloc`.
//!
//! - [`frame`]: packets (`$body#checksum`), notifications (`%body#checksum`),
//!   acknowledgments (`+`, `-`) and the interrupt byte; run-length
//!   expansion and the escapes of binary data, as GDB's `remote.c` reads
//!   and writes them.
//! - [`link`]: one side of a connection, client or server: acknowledgments,
//!   resends on `-`, damaged packets and no-ack mode, by a [`link::Policy`]
//!   for what the protocol leaves to each side.
//! - [`client`]: a client's exchange over a link: one request at a time,
//!   none while the target runs, console output and the stop that ends a
//!   run told from a reply.
//! - [`request`]: what a client sends, parsed for a server
//!   ([`Request::parse`]) and written by a client ([`Request::write`]),
//!   with what each expects in reply ([`Request::expects`]) and whether it
//!   resumes the target ([`Request::resumes`]).
//! - [`reply`]: what a server answers: the status of a reply (`OK`, an
//!   error, or empty for a request it does not know), checked against what
//!   the request expects ([`reply::Expect::check`]); thread lists, read
//!   part by part ([`reply::ThreadLister`]); the current thread, section
//!   offsets, `qXfer` chunks, the `vCont` actions it supports, binary
//!   memory (`x`, in GDB's and LLDB's ways), `vFile` results, and how much
//!   data a reply of a given packet size carries.
//! - [`stop`]: stop replies (why the target stopped, or that it exited)
//!   and console output.
//! - [`signal`]: signals by GDB's numbers, which every packet carrying one
//!   uses whatever the target, and their names.
//! - [`features`]: `qSupported` features, the client's and the server's,
//!   borrowed or owned ([`features::Features`]).
//! - [`target`]: target descriptions (`target.xml` and the documents it
//!   includes, loaded with caps by [`target::Loader`]): the architecture,
//!   the registers numbered, and where each sits in a `g` reply
//!   ([`target::Layout`]).
//! - [`xfer`]: reading any `qXfer` object window by window
//!   ([`xfer::Reader`]), and the other documents it reads: the thread
//!   list, the loaded libraries, the memory map, and data about the
//!   operating system such as its processes.
//! - [`thread`]: process and thread ids (`p1.2`, `-1`, `0`).
//! - [`lldb`]: LLDB's extensions a server answers for lldb: what the target
//!   is (`qHostInfo`, `qProcessInfo`), what memory is where
//!   (`qMemoryRegionInfo`) and how many watchpoints it has
//!   (`qWatchpointSupportInfo`).
//! - [`hex`]: data, register values and numbers in hexadecimal.
//!
//! A reply is read by the request it answers: `E01` is an error, but
//! `e01f` is the bytes a memory read asked for. A client checks a reply
//! against what its request expects ([`Request::expects`],
//! [`reply::Expect::check`]), which reads the status first as GDB does,
//! and reads the data with the parser of the request it sent.
//!
//! ```
//! use gdb_remote::Request;
//! use gdb_remote::frame::{Decoder, Frame, write_packet};
//! use gdb_remote::reply::Status;
//!
//! // A client: write a request, read the reply.
//! let mut body = Vec::new();
//! Request::ReadMemory { address: 0x401000, length: 16 }.write(&mut body);
//! let mut out = Vec::new();
//! write_packet(&mut out, &body);
//! assert_eq!(out, b"$m401000,10#1f");
//!
//! let mut decoder = Decoder::new();
//! let frames: Vec<Frame> = decoder.decode(b"+$E14#aa").collect();
//! let [Frame::Ack, Frame::Packet(reply)] = &frames[..] else { panic!() };
//! assert!(matches!(Status::parse(reply), Some(Status::Error(_))));
//! ```
//!
//! The protocol is described in GDB's manual, appendix "GDB Remote Serial
//! Protocol".

#![no_std]

extern crate alloc;

use core::fmt;

pub mod client;
pub mod features;
pub mod frame;
pub mod hex;
pub mod link;
pub mod lldb;
pub mod reply;
pub mod request;
pub mod signal;
pub mod stop;
pub mod target;
pub mod thread;
pub mod xfer;
mod xml;

pub use request::Request;

/// A packet that does not read: a field missing, or not what the protocol
/// says it is. Names the field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed {}", self.0)
    }
}

impl core::error::Error for Malformed {}

/// `bytes` split around the first `separator`.
fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&byte| byte == separator)?;
    Some((bytes.get(..at)?, bytes.get(at + 1..)?))
}

/// `bytes` split around the last `separator`.
fn rsplit_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().rposition(|&byte| byte == separator)?;
    Some((bytes.get(..at)?, bytes.get(at + 1..)?))
}

/// `bytes` as text, else [`Malformed`] naming `what`.
fn text<'a>(bytes: &'a [u8], what: &'static str) -> Result<&'a str, Malformed> {
    core::str::from_utf8(bytes).map_err(|_| Malformed(what))
}
