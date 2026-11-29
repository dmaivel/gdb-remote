//! Replies: what a server answers, written by a server and read by a
//! client after the request it sent. A client checks a reply with
//! [`Expect::check`], by what the request expects
//! ([`Request::expects`](crate::Request::expects)), or with
//! [`Status::parse`]; what is not a status is the request's data,
//! which the parser of that request reads: [`crate::hex`] for registers
//! and memory, [`parse_binary_memory`], [`XferChunk`], [`ThreadList`],
//! [`parse_current_thread`], [`Offsets`], [`ResumeActions`],
//! [`FileReply`] (with [`FileStat`]), and [`crate::stop`] for stop
//! replies.

use alloc::vec::Vec;
use core::fmt;

use crate::features::Features;
use crate::frame::{ESCAPE, escape, needs_escape, unescape};
use crate::request::{Action, ActionKind};
use crate::thread::ThreadId;
use crate::xfer::XferError;
use crate::{Malformed, Request, hex, split_once};

/// A reply that is not the request's data.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status<'a> {
    /// `OK`.
    Ok,
    /// An error.
    Error(ErrorCode<'a>),
    /// The empty reply: the server does not know the request.
    Unsupported,
}

/// What an error says.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode<'a> {
    /// `E` and two hexadecimal digits.
    Number(u8),
    /// `E.` and a text.
    Text(&'a [u8]),
}

/// The error as it was sent: `E01`, or `E.` and the text (bytes that are
/// not UTF-8 shown as U+FFFD).
impl fmt::Display for ErrorCode<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(number) => write!(f, "E{number:02x}"),
            Self::Text(text) => {
                f.write_str("E.")?;
                for chunk in text.utf8_chunks() {
                    f.write_str(chunk.valid())?;
                    if !chunk.invalid().is_empty() {
                        f.write_str("\u{fffd}")?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl<'a> Status<'a> {
    /// `body` as a status, if it is one, by GDB's rule: `OK`; an error,
    /// `E` and exactly two hexadecimal digits or `E.` and a text; or the
    /// empty reply. `None` for anything else, which is the request's data
    /// (`E01` is an error, `e01f` and `E01F` data).
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        match *body {
            [] => Some(Self::Unsupported),
            [b'O', b'K'] => Some(Self::Ok),
            [b'E', b'.', ref text @ ..] => Some(Self::Error(ErrorCode::Text(text))),
            [b'E', high, low] => Some(Self::Error(ErrorCode::Number(hex::pair(high, low)?))),
            _ => None,
        }
    }

    /// Appends the status.
    pub fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Ok => out.extend_from_slice(b"OK"),
            Self::Error(ErrorCode::Number(number)) => {
                out.push(b'E');
                hex::write_byte(out, number);
            }
            Self::Error(ErrorCode::Text(text)) => {
                out.extend_from_slice(b"E.");
                out.extend_from_slice(text);
            }
            Self::Unsupported => {}
        }
    }
}

/// What a reply is, by the request it answers
/// ([`Request::expects`](crate::Request::expects)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// `OK`.
    Ok,
    /// The request's data.
    Data,
    /// A stop reply.
    Stop,
    /// No reply, or the empty one.
    Nothing,
}

impl Expect {
    /// `body` checked against what the request expects: the data or the
    /// stop reply, or nothing (`&[]`) for `OK` and for the empty reply
    /// [`Expect::Nothing`] allows. A body that reads as a status is one,
    /// by GDB's rule ([`Status::parse`]).
    ///
    /// # Errors
    ///
    /// [`Unexpected`]: an error, the empty reply to a request the server
    /// does not know, `OK` where data or a stop reply belonged, or data
    /// where `OK` or nothing did.
    pub fn check(self, body: &[u8]) -> Result<&[u8], Unexpected<'_>> {
        match (self, Status::parse(body)) {
            (_, Some(Status::Error(code))) => Err(Unexpected::Error(code)),
            (Self::Nothing, Some(Status::Unsupported)) | (Self::Ok, Some(Status::Ok)) => Ok(&[]),
            (Self::Ok | Self::Data | Self::Stop, Some(Status::Unsupported)) => {
                Err(Unexpected::Unsupported)
            }
            (Self::Data | Self::Stop | Self::Nothing, Some(Status::Ok)) => Err(Unexpected::Ok),
            (Self::Data | Self::Stop, None) => Ok(body),
            (Self::Ok | Self::Nothing, None) => Err(Unexpected::Data(body)),
        }
    }
}

/// A reply that is not what its request expects ([`Expect::check`]).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unexpected<'a> {
    /// An error.
    Error(ErrorCode<'a>),
    /// The empty reply: the server does not know the request.
    Unsupported,
    /// `OK` where data or a stop reply belonged.
    Ok,
    /// Data where `OK` or nothing belonged: the body.
    Data(&'a [u8]),
}

impl fmt::Display for Unexpected<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error(code) => write!(f, "error {code}"),
            Self::Unsupported => f.write_str("the empty reply: not supported"),
            Self::Ok => f.write_str("`OK` where data belonged"),
            Self::Data(_) => f.write_str("data where `OK` belonged"),
        }
    }
}

impl core::error::Error for Unexpected<'_> {}

/// Whether a server knows a request (`p`, `P`, `x`, `X`, `vFile`...),
/// learnt from its replies: the empty reply says it does not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Probe {
    /// No reply yet.
    #[default]
    Unknown,
    /// A reply other than the empty one, an error included.
    Yes,
    /// The empty reply.
    No,
}

impl Probe {
    /// Takes `reply`, a reply to the request, and returns what it says.
    #[must_use]
    pub fn note(&mut self, reply: &[u8]) -> Self {
        *self = if reply.is_empty() {
            Self::No
        } else {
            Self::Yes
        };
        *self
    }
}

/// A part of a `qXfer` read: its data, and whether more follows (`m`) or
/// this is the end (`l`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XferChunk {
    /// Whether more follows.
    pub more: bool,
    /// The data, escapes removed.
    pub data: Vec<u8>,
}

impl XferChunk {
    /// `m` or `l` and binary data.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it starts with neither, or its data ends with an
    /// escape.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let mut data = Vec::new();
        let more = Self::parse_into(body, &mut data)?;
        Ok(Self { more, data })
    }

    /// `m` or `l` and binary data, the data appended to `out` with its
    /// escapes removed; whether more follows. A reader of a whole object
    /// gathers its windows this way into one buffer.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it starts with neither, or its data ends with an
    /// escape; `out` is then as it was.
    pub fn parse_into(body: &[u8], out: &mut Vec<u8>) -> Result<bool, Malformed> {
        let (more, escaped) = match body.split_first() {
            Some((b'm', escaped)) => (true, escaped),
            Some((b'l', escaped)) => (false, escaped),
            _ => return Err(Malformed("qXfer reply")),
        };
        let before = out.len();
        unescape(out, escaped).map_err(|_| {
            out.truncate(before);
            Malformed("qXfer reply")
        })?;
        Ok(more)
    }

    /// Appends `m` or `l` and the data, escaped.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(if self.more { b'm' } else { b'l' });
        escape(out, &self.data);
    }

    /// What a server answers a read of `length` bytes at `offset` of
    /// `object`: as much as fits in `length` bytes once escaped, and `m`
    /// while more follows. Past the end, `l` and nothing. One byte is sent
    /// even if its escape does not fit, so every read makes progress.
    pub fn window(object: &[u8], offset: u64, length: u64) -> Self {
        let start = usize::try_from(offset).map_or(object.len(), |offset| offset.min(object.len()));
        let rest = object.get(start..).unwrap_or_default();
        let mut budget = length;
        let fits = rest
            .iter()
            .take_while(|&&byte| {
                let cost = if needs_escape(byte) { 2 } else { 1 };
                budget.checked_sub(cost).map(|left| budget = left).is_some()
            })
            .count();
        let taken = fits.max(usize::from(length > 0)).min(rest.len());
        Self {
            more: taken < rest.len(),
            data: rest.get(..taken).unwrap_or_default().to_vec(),
        }
    }
}

/// A part of the thread list (`qfThreadInfo`, `qsThreadInfo`): threads
/// and more to ask for (`m`), or the end (`l`, no threads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadList {
    /// Whether more follows.
    pub more: bool,
    /// The threads.
    pub threads: Vec<ThreadId>,
}

impl ThreadList {
    /// `m` and comma-separated thread ids, or `l`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it is neither, or an id does not read.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        match body.split_first() {
            Some((b'l', [])) => Ok(Self {
                more: false,
                threads: Vec::new(),
            }),
            Some((b'm', ids)) if !ids.is_empty() => Ok(Self {
                more: true,
                threads: ids
                    .split(|&byte| byte == b',')
                    .map(ThreadId::parse)
                    .collect::<Result<_, _>>()?,
            }),
            _ => Err(Malformed("thread list")),
        }
    }

    /// Appends the list: `m` and the ids if there are any, else `l`.
    pub fn write(&self, out: &mut Vec<u8>) {
        if self.threads.is_empty() {
            out.push(b'l');
            return;
        }
        out.push(b'm');
        for (n, thread) in self.threads.iter().enumerate() {
            if n > 0 {
                out.push(b',');
            }
            thread.write(out);
        }
    }
}

/// The current thread, from a `qC` reply: `QC` and its id.
///
/// # Errors
///
/// [`Malformed`] if it is not `QC` and an id.
pub fn parse_current_thread(body: &[u8]) -> Result<ThreadId, Malformed> {
    ThreadId::parse(body.strip_prefix(b"QC").ok_or(Malformed("qC reply"))?)
}

/// Appends a `qC` reply.
pub fn write_current_thread(out: &mut Vec<u8>, thread: &ThreadId) {
    out.extend_from_slice(b"QC");
    thread.write(out);
}

/// Where the program was loaded, from a `qOffsets` reply: what to add to
/// its sections' or segments' addresses.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offsets {
    /// `Text=x;Data=y[;Bss=z]`.
    Sections {
        /// The text section's.
        text: u64,
        /// The data section's.
        data: u64,
        /// The bss section's, if given (else the data's).
        bss: Option<u64>,
    },
    /// `TextSeg=x[;DataSeg=y]`.
    Segments {
        /// The text segment's.
        text: u64,
        /// The data segment's, if given.
        data: Option<u64>,
    },
}

impl Offsets {
    /// A `qOffsets` reply.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a field is unknown, repeated or missing, or not a
    /// number.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let mut fields: [Option<u64>; 5] = [None; 5];
        for field in body.split(|&byte| byte == b';') {
            let (name, value) = split_once(field, b'=').ok_or(Malformed("qOffsets reply"))?;
            let slot = match name {
                b"Text" => 0,
                b"Data" => 1,
                b"Bss" => 2,
                b"TextSeg" => 3,
                b"DataSeg" => 4,
                _ => return Err(Malformed("qOffsets reply")),
            };
            let place = fields.get_mut(slot).ok_or(Malformed("qOffsets reply"))?;
            if place.replace(hex::read_number(value)?).is_some() {
                return Err(Malformed("qOffsets reply"));
            }
        }
        match fields {
            [Some(text), Some(data), bss, None, None] => Ok(Self::Sections { text, data, bss }),
            [None, None, None, Some(text), data] => Ok(Self::Segments { text, data }),
            _ => Err(Malformed("qOffsets reply")),
        }
    }

    /// Appends the reply.
    pub fn write(&self, out: &mut Vec<u8>) {
        fn field(out: &mut Vec<u8>, name: &[u8], value: u64, first: bool) {
            if !first {
                out.push(b';');
            }
            out.extend_from_slice(name);
            out.push(b'=');
            hex::write_number(out, value);
        }
        match *self {
            Self::Sections { text, data, bss } => {
                field(out, b"Text", text, true);
                field(out, b"Data", data, false);
                if let Some(bss) = bss {
                    field(out, b"Bss", bss, false);
                }
            }
            Self::Segments { text, data } => {
                field(out, b"TextSeg", text, true);
                if let Some(data) = data {
                    field(out, b"DataSeg", data, false);
                }
            }
        }
    }
}

/// The `vCont` actions a server supports, from its `vCont?` reply
/// (`vCont;c;C;s;S;t;r`). Letters the crate does not know are left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeActions(u8);

impl ResumeActions {
    /// The actions `kinds` name.
    pub fn of(kinds: &[ActionKind]) -> Self {
        Self(kinds.iter().fold(0, |bits, &kind| bits | bit(kind)))
    }

    /// Whether the server supports `action`.
    pub fn supports(self, action: Action) -> bool {
        self.contains(action.kind())
    }

    /// Whether the server supports actions of `kind`.
    pub fn contains(self, kind: ActionKind) -> bool {
        self.0 & bit(kind) != 0
    }

    /// A `vCont?` reply.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it does not start with `vCont`, or an action is
    /// empty.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let rest = body
            .strip_prefix(b"vCont")
            .ok_or(Malformed("vCont? reply"))?;
        if rest.is_empty() {
            return Ok(Self(0));
        }
        let rest = rest.strip_prefix(b";").ok_or(Malformed("vCont? reply"))?;
        let mut bits = 0;
        for letter in rest.split(|&byte| byte == b';') {
            match *letter {
                [] => return Err(Malformed("vCont? reply")),
                [letter] => {
                    if let Some(kind) = ActionKind::of_letter(letter) {
                        bits |= bit(kind);
                    }
                }
                _ => {}
            }
        }
        Ok(Self(bits))
    }

    /// Appends the reply.
    pub fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"vCont");
        for kind in ActionKind::ALL {
            if self.0 & bit(kind) != 0 {
                out.extend_from_slice(&[b';', kind.letter()]);
            }
        }
    }
}

fn bit(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Continue => 1,
        ActionKind::ContinueSignal => 2,
        ActionKind::Step => 4,
        ActionKind::StepSignal => 8,
        ActionKind::Stop => 16,
        ActionKind::RangeStep => 32,
    }
}

/// How a server answers `x`, the binary memory read: GDB's way (`b` and
/// the data) or LLDB's, which came first (the data alone, `OK` for none).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryUpload {
    /// `b` and the data. GDB reads memory with `x` only from a server
    /// whose features say `binary-upload+`.
    Gdb,
    /// The data alone; `OK` when there is none. Data that reads as a
    /// status is ambiguous: a writer escapes its first byte.
    Lldb,
}

impl BinaryUpload {
    /// The way a server's features say: GDB's with `binary-upload+`.
    pub fn of(features: &Features) -> Option<Self> {
        features.supports("binary-upload").then_some(Self::Gdb)
    }

    /// The way a server answers the probe `x0,0`, as GDB tells them apart:
    /// `b` is GDB's, `OK` LLDB's; anything else, no `x`.
    pub fn probe(body: &[u8]) -> Option<Self> {
        match body {
            b"b" => Some(Self::Gdb),
            b"OK" => Some(Self::Lldb),
            _ => None,
        }
    }
}

/// The bytes of an `x` reply in `dialect`, after [`Status::parse`] has
/// ruled out an error (and, in LLDB's way, `OK`, which is no bytes).
///
/// # Errors
///
/// [`Malformed`] if GDB's reply lacks its `b`, or the data ends with an
/// escape.
pub fn parse_binary_memory(body: &[u8], dialect: BinaryUpload) -> Result<Vec<u8>, Malformed> {
    let escaped = match dialect {
        BinaryUpload::Gdb => body.strip_prefix(b"b").ok_or(Malformed("x reply"))?,
        BinaryUpload::Lldb if body == b"OK" => &[],
        BinaryUpload::Lldb => body,
    };
    let mut data = Vec::new();
    unescape(&mut data, escaped).map_err(|_| Malformed("x reply"))?;
    Ok(data)
}

/// Appends an `x` reply in `dialect`. In LLDB's way, no data is `OK`, and
/// data that would read as a status has its first byte escaped.
pub fn write_binary_memory(out: &mut Vec<u8>, data: &[u8], dialect: BinaryUpload) {
    match dialect {
        BinaryUpload::Gdb => {
            out.push(b'b');
            escape(out, data);
        }
        BinaryUpload::Lldb => {
            let Some((&first, rest)) = data.split_first() else {
                out.extend_from_slice(b"OK");
                return;
            };
            let start = out.len();
            escape(out, data);
            if out
                .get(start..)
                .is_some_and(|body| Status::parse(body).is_some())
            {
                out.truncate(start);
                out.extend_from_slice(&[ESCAPE, first ^ 0x20]);
                escape(out, rest);
            }
        }
    }
}

/// A `vFile` reply: `F`, the result, the error number if the operation
/// failed, and the data it returns (`pread`, `readlink`, `fstat`) as a
/// binary attachment after `;`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileReply {
    /// The result: a file descriptor, a count, 0, or -1 for an error.
    pub result: i64,
    /// The protocol's error number, when the operation failed.
    pub errno: Option<u64>,
    /// The data, if the reply has an attachment (a read of nothing has
    /// an empty one).
    pub attachment: Option<Vec<u8>>,
}

impl FileReply {
    /// The reply of an operation that succeeded with `result`.
    pub fn success(result: i64) -> Self {
        Self {
            result,
            errno: None,
            attachment: None,
        }
    }

    /// The reply of an operation that failed with the protocol's `errno`
    /// ([`errno`]): -1 and the number.
    pub fn failure(errno: u64) -> Self {
        Self {
            result: -1,
            errno: Some(errno),
            attachment: None,
        }
    }

    /// The result (a file descriptor, a count, or 0), if not negative.
    ///
    /// # Errors
    ///
    /// The error number of a negative result: the reply's, else
    /// [`errno::EUNKNOWN`].
    pub fn result(&self) -> Result<u64, u64> {
        u64::try_from(self.result).map_err(|_| self.errno.unwrap_or(errno::EUNKNOWN))
    }

    /// `F result[,errno][;attachment]`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it does not start with `F`, a number does not
    /// read, or the attachment ends with an escape.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let rest = body.strip_prefix(b"F").ok_or(Malformed("vFile reply"))?;
        let (numbers, attachment) = match split_once(rest, b';') {
            Some((numbers, escaped)) => {
                let mut data = Vec::new();
                unescape(&mut data, escaped).map_err(|_| Malformed("vFile reply"))?;
                (numbers, Some(data))
            }
            None => (rest, None),
        };
        let (result, errno) = match split_once(numbers, b',') {
            Some((result, errno)) => (result, Some(hex::read_number(errno)?)),
            None => (numbers, None),
        };
        let result = match result.strip_prefix(b"-") {
            Some(magnitude) => 0i64.checked_sub_unsigned(hex::read_number(magnitude)?),
            None => i64::try_from(hex::read_number(result)?).ok(),
        }
        .ok_or(Malformed("vFile reply"))?;
        Ok(Self {
            result,
            errno,
            attachment,
        })
    }

    /// Appends the reply.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(b'F');
        if self.result < 0 {
            out.push(b'-');
        }
        hex::write_number(out, self.result.unsigned_abs());
        if let Some(errno) = self.errno {
            out.push(b',');
            hex::write_number(out, errno);
        }
        if let Some(attachment) = &self.attachment {
            out.push(b';');
            escape(out, attachment);
        }
    }
}

/// The error numbers of `vFile` replies: the protocol's own, whatever the
/// host's are.
pub mod errno {
    /// Operation not permitted.
    pub const EPERM: u64 = 1;
    /// No such file or directory.
    pub const ENOENT: u64 = 2;
    /// Interrupted system call.
    pub const EINTR: u64 = 4;
    /// Bad file descriptor.
    pub const EBADF: u64 = 9;
    /// Permission denied.
    pub const EACCES: u64 = 13;
    /// Bad address.
    pub const EFAULT: u64 = 14;
    /// Device or resource busy.
    pub const EBUSY: u64 = 16;
    /// File exists.
    pub const EEXIST: u64 = 17;
    /// No such device.
    pub const ENODEV: u64 = 19;
    /// Not a directory.
    pub const ENOTDIR: u64 = 20;
    /// Is a directory.
    pub const EISDIR: u64 = 21;
    /// Invalid argument.
    pub const EINVAL: u64 = 22;
    /// Too many open files in the system.
    pub const ENFILE: u64 = 23;
    /// Too many open files.
    pub const EMFILE: u64 = 24;
    /// File too large.
    pub const EFBIG: u64 = 27;
    /// No space left on device.
    pub const ENOSPC: u64 = 28;
    /// Illegal seek.
    pub const ESPIPE: u64 = 29;
    /// Read-only file system.
    pub const EROFS: u64 = 30;
    /// File name too long.
    pub const ENAMETOOLONG: u64 = 91;
    /// Any other error.
    pub const EUNKNOWN: u64 = 9999;
}

/// A file's `struct stat`, the attachment of a `vFile` `fstat`, `stat` or
/// `lstat` reply: GDB's own layout, every field big-endian, 64 bytes.
/// The mode bits are the protocol's ([`FileStat::REGULAR`] and the
/// permission bits), whatever the host's are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStat {
    /// The device.
    pub device: u32,
    /// The inode.
    pub inode: u32,
    /// The file's type and permissions.
    pub mode: u32,
    /// How many links name it.
    pub links: u32,
    /// The owner's user id.
    pub uid: u32,
    /// The owner's group id.
    pub gid: u32,
    /// The device it is, if it is one.
    pub rdev: u32,
    /// Its size in bytes.
    pub size: u64,
    /// The block size of its file system.
    pub block_size: u64,
    /// How many 512-byte blocks it takes.
    pub blocks: u64,
    /// When it was last read, in seconds since 1970.
    pub accessed: u32,
    /// When it was last written.
    pub modified: u32,
    /// When its status last changed.
    pub changed: u32,
}

impl FileStat {
    /// Its size on the wire.
    pub const SIZE: usize = 64;
    /// The mode bit of a regular file.
    pub const REGULAR: u32 = 0o100_000;
    /// The mode bit of a directory.
    pub const DIRECTORY: u32 = 0o40_000;
    /// The mode bit of read by the owner.
    pub const OWNER_READ: u32 = 0o400;
    /// The mode bit of write by the owner.
    pub const OWNER_WRITE: u32 = 0o200;
    /// The mode bit of execute by the owner.
    pub const OWNER_EXECUTE: u32 = 0o100;
    /// The mode bit of read by the owner's group.
    pub const GROUP_READ: u32 = 0o040;
    /// The mode bit of write by the owner's group.
    pub const GROUP_WRITE: u32 = 0o020;
    /// The mode bit of execute by the owner's group.
    pub const GROUP_EXECUTE: u32 = 0o010;
    /// The mode bit of read by others.
    pub const OTHERS_READ: u32 = 0o004;
    /// The mode bit of write by others.
    pub const OTHERS_WRITE: u32 = 0o002;
    /// The mode bit of execute by others.
    pub const OTHERS_EXECUTE: u32 = 0o001;

    /// The attachment's 64 bytes.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it is another length.
    pub fn parse(bytes: &[u8]) -> Result<Self, Malformed> {
        let bytes: &[u8; Self::SIZE] = bytes.try_into().map_err(|_| Malformed("struct stat"))?;
        // Seven words, three longs, three words.
        let field = |at: usize, len: usize| {
            bytes.get(at..at + len).map_or(0, |field| {
                field
                    .iter()
                    .fold(0u64, |value, &byte| (value << 8) | u64::from(byte))
            })
        };
        let word = |n: usize| u32::try_from(field(n * 4, 4)).unwrap_or(0);
        let long = |at: usize| field(at, 8);
        Ok(Self {
            device: word(0),
            inode: word(1),
            mode: word(2),
            links: word(3),
            uid: word(4),
            gid: word(5),
            rdev: word(6),
            size: long(28),
            block_size: long(36),
            blocks: long(44),
            accessed: word(13),
            modified: word(14),
            changed: word(15),
        })
    }

    /// Appends the 64 bytes, unescaped: a reply escapes them as its
    /// attachment ([`FileReply::write`]).
    pub fn write(&self, out: &mut Vec<u8>) {
        for word in [
            self.device,
            self.inode,
            self.mode,
            self.links,
            self.uid,
            self.gid,
            self.rdev,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        for long in [self.size, self.block_size, self.blocks] {
            out.extend_from_slice(&long.to_be_bytes());
        }
        for word in [self.accessed, self.modified, self.changed] {
            out.extend_from_slice(&word.to_be_bytes());
        }
    }
}

/// The most bytes of data a packet carries in hexadecimal after at most
/// one letter (an `m` reply, `O` console output) so that its body stays
/// within `packet_size` bytes, a server's `PacketSize`: two digits a
/// byte, so `(packet_size - 1) / 2`. Zero when not one byte fits.
pub fn hex_capacity(packet_size: usize) -> usize {
    packet_size.saturating_sub(1) / 2
}

/// The most bytes of binary data a packet carries after `header` bytes
/// so that its body stays within `packet_size` bytes, a server's
/// `PacketSize`, even if every byte is escaped:
/// `(packet_size - header) / 2`. Zero when not one byte fits.
///
/// The header of an `x` reply is `b` in GDB's way (1 byte) and nothing in
/// LLDB's; that of a `vFile:pread` reply is `F`, the count in hexadecimal
/// and `;`, at most 18 bytes. The same bound holds for hexadecimal data
/// after a header, two digits a byte (an `M` request after its address
/// and length).
pub fn binary_capacity(packet_size: usize, header: usize) -> usize {
    packet_size.saturating_sub(header) / 2
}

/// The thread list read part by part: `qfThreadInfo` for the first part,
/// `qsThreadInfo` for each next, until a part ends it (`l`). A server
/// that never ends it is stopped after the most parts the caller allows.
#[derive(Clone, Debug)]
pub struct ThreadLister {
    parts: usize,
    max_parts: usize,
    threads: Vec<ThreadId>,
    done: bool,
}

impl ThreadLister {
    /// A listing of at most `max_parts` parts.
    pub fn new(max_parts: usize) -> Self {
        Self {
            parts: 0,
            max_parts,
            threads: Vec::new(),
            done: false,
        }
    }

    /// The request for the next part: `qfThreadInfo`, then
    /// `qsThreadInfo`. `None` once the list ended, or `max_parts` parts
    /// were asked for.
    pub fn next(&self) -> Option<Request<'static>> {
        if self.done || self.parts >= self.max_parts {
            return None;
        }
        Some(if self.parts == 0 {
            Request::FirstThreads
        } else {
            Request::NextThreads
        })
    }

    /// Takes the reply to the request [`Self::next`] gave; whether the
    /// list ended. A reply after the end changes nothing. An error ends
    /// the listing.
    ///
    /// # Errors
    ///
    /// [`XferError::Unexpected`] for a status: an error, `OK`, or the
    /// empty reply (the server does not list threads this way);
    /// [`XferError::Malformed`] if the part does not read;
    /// [`XferError::TooLong`] with `max_parts` if the last part allowed
    /// says more follows.
    pub fn feed<'a>(&mut self, reply: &'a [u8]) -> Result<bool, XferError<'a>> {
        if self.done {
            return Ok(true);
        }
        self.parts = self.parts.saturating_add(1);
        let body = Expect::Data.check(reply).map_err(XferError::Unexpected)?;
        let more = thread_list_into(body, &mut self.threads).map_err(XferError::Malformed)?;
        if !more {
            self.done = true;
            return Ok(true);
        }
        if self.parts >= self.max_parts {
            return Err(XferError::TooLong {
                limit: self.max_parts,
            });
        }
        Ok(false)
    }

    /// The threads listed, in order.
    pub fn finish(self) -> Vec<ThreadId> {
        self.threads
    }
}

/// A part of the thread list as [`ThreadList::parse`] reads it, its
/// threads appended to `out`; whether more follows. On an error `out` is
/// as it was.
fn thread_list_into(body: &[u8], out: &mut Vec<ThreadId>) -> Result<bool, Malformed> {
    match body.split_first() {
        Some((b'l', [])) => Ok(false),
        Some((b'm', ids)) if !ids.is_empty() => {
            let before = out.len();
            for id in ids.split(|&byte| byte == b',') {
                match ThreadId::parse(id) {
                    Ok(id) => out.push(id),
                    Err(error) => {
                        out.truncate(before);
                        return Err(error);
                    }
                }
            }
            Ok(true)
        }
        _ => Err(Malformed("thread list")),
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;
    use core::num::NonZeroU64;

    use super::*;
    use crate::thread::Id;

    #[test]
    fn statuses_follow_gdbs_rule() {
        assert_eq!(Status::parse(b"OK"), Some(Status::Ok));
        assert_eq!(Status::parse(b""), Some(Status::Unsupported));
        assert_eq!(
            Status::parse(b"E0a"),
            Some(Status::Error(ErrorCode::Number(10)))
        );
        assert_eq!(
            Status::parse(b"E.no such process"),
            Some(Status::Error(ErrorCode::Text(b"no such process")))
        );
        // Data that looks like an error is data.
        assert_eq!(Status::parse(b"E01F"), None);
        assert_eq!(Status::parse(b"e01f"), None);
        assert_eq!(Status::parse(b"EZZ"), None);
        let mut out = Vec::new();
        Status::Error(ErrorCode::Number(1)).write(&mut out);
        assert_eq!(out, b"E01");
    }

    #[test]
    fn checks_give_what_each_expectation_accepts() {
        let expects = [Expect::Ok, Expect::Data, Expect::Stop, Expect::Nothing];
        let checked = |body: &'static [u8]| expects.map(|expect| expect.check(body));
        let error = Err(Unexpected::Error(ErrorCode::Number(1)));
        assert_eq!(checked(b"E01"), [error; 4]);
        assert_eq!(
            checked(b"E.busy")[1],
            Err(Unexpected::Error(ErrorCode::Text(b"busy")))
        );
        assert_eq!(
            checked(b"OK"),
            [
                Ok(&b""[..]),
                Err(Unexpected::Ok),
                Err(Unexpected::Ok),
                Err(Unexpected::Ok)
            ]
        );
        assert_eq!(
            checked(b""),
            [
                Err(Unexpected::Unsupported),
                Err(Unexpected::Unsupported),
                Err(Unexpected::Unsupported),
                Ok(&b""[..])
            ]
        );
        // Data that looks like an error is data.
        assert_eq!(
            checked(b"E01F"),
            [
                Err(Unexpected::Data(b"E01F")),
                Ok(&b"E01F"[..]),
                Ok(&b"E01F"[..]),
                Err(Unexpected::Data(b"E01F"))
            ]
        );
        assert_eq!(Expect::Stop.check(b"T05"), Ok(&b"T05"[..]));
        let text = Unexpected::Error(ErrorCode::Text(b"no \xff"));
        assert_eq!(format!("{text}"), "error E.no \u{fffd}");
        assert_eq!(format!("{}", ErrorCode::Number(0x1f)), "E1f");
    }

    #[test]
    fn a_probe_says_no_after_the_empty_reply_only() {
        let mut probe = Probe::default();
        assert_eq!(probe, Probe::Unknown);
        assert_eq!(probe.note(b"E01"), Probe::Yes);
        assert_eq!(probe.note(b""), Probe::No);
        assert_eq!(probe, Probe::No);
        assert_eq!(probe.note(b"00"), Probe::Yes);
    }

    #[test]
    fn xfer_chunks_carry_escaped_binary_data() {
        let chunk = XferChunk {
            more: true,
            data: b"<a>#$}*</a>".to_vec(),
        };
        let mut out = Vec::new();
        chunk.write(&mut out);
        assert_eq!(out, b"m<a>}\x03}\x04}]}\n</a>");
        assert_eq!(XferChunk::parse(&out), Ok(chunk));
        assert_eq!(
            XferChunk::parse(b"l"),
            Ok(XferChunk {
                more: false,
                data: Vec::new()
            })
        );
        assert!(XferChunk::parse(b"x").is_err());
    }

    #[test]
    fn thread_lists_end_with_l() {
        let list = ThreadList::parse(b"mp1.1,p1.2").unwrap();
        assert!(list.more);
        assert_eq!(list.threads.len(), 2);
        assert_eq!(
            ThreadList::parse(b"l"),
            Ok(ThreadList {
                more: false,
                threads: Vec::new()
            })
        );
        assert!(ThreadList::parse(b"m").is_err());
        assert!(ThreadList::parse(b"l1").is_err());
        assert_eq!(
            parse_current_thread(b"QC1f"),
            Ok(ThreadId::thread(Id::Is(NonZeroU64::new(0x1f).unwrap())))
        );
    }

    #[test]
    fn offsets_are_sections_or_segments() {
        assert_eq!(
            Offsets::parse(b"Text=1000;Data=1000;Bss=1000"),
            Ok(Offsets::Sections {
                text: 0x1000,
                data: 0x1000,
                bss: Some(0x1000)
            })
        );
        assert_eq!(
            Offsets::parse(b"TextSeg=400000"),
            Ok(Offsets::Segments {
                text: 0x40_0000,
                data: None
            })
        );
        assert!(Offsets::parse(b"Text=1").is_err());
        assert!(Offsets::parse(b"Text=1;Data=2;Text=3").is_err());
        assert!(Offsets::parse(b"Text=1;Data=2;TextSeg=3").is_err());
    }

    #[test]
    fn resume_actions_ignore_letters_they_do_not_know() {
        let actions = ResumeActions::parse(b"vCont;c;C;s;S;x;yz").unwrap();
        assert!(actions.supports(Action::Step));
        assert!(actions.supports(Action::ContinueSignal(9)));
        assert!(!actions.supports(Action::Stop));
        assert!(actions.contains(ActionKind::StepSignal));
        assert!(!actions.contains(ActionKind::RangeStep));
        let mut out = Vec::new();
        actions.write(&mut out);
        assert_eq!(out, b"vCont;c;C;s;S");
        assert_eq!(ResumeActions::parse(b"vCont"), Ok(ResumeActions::default()));
        assert!(ResumeActions::parse(b"vCont;").is_err());
    }

    #[test]
    fn binary_memory_reads_in_either_dialect() {
        let features = Features::parse(b"PacketSize=4000;binary-upload+").unwrap();
        assert_eq!(BinaryUpload::of(&features), Some(BinaryUpload::Gdb));
        let features = Features::parse(b"PacketSize=4000;binary-upload-").unwrap();
        assert_eq!(BinaryUpload::of(&features), None);
        assert_eq!(BinaryUpload::probe(b"b"), Some(BinaryUpload::Gdb));
        assert_eq!(BinaryUpload::probe(b"OK"), Some(BinaryUpload::Lldb));
        assert_eq!(BinaryUpload::probe(b""), None);
        assert!(parse_binary_memory(b"b}", BinaryUpload::Gdb).is_err());
        assert_eq!(
            parse_binary_memory(b"b}]x", BinaryUpload::Gdb),
            Ok(b"}x".to_vec())
        );
        assert!(parse_binary_memory(b"}]x", BinaryUpload::Gdb).is_err());
        assert_eq!(
            parse_binary_memory(b"OK", BinaryUpload::Lldb),
            Ok(Vec::new())
        );
        for (data, written) in [
            (&b""[..], &b"OK"[..]),
            (b"OK", b"}oK"),
            (b"E01", b"}e01"),
            (b"E011", b"E011"),
        ] {
            let mut out = Vec::new();
            write_binary_memory(&mut out, data, BinaryUpload::Lldb);
            assert_eq!(out, written, "{data:?}");
            assert_eq!(
                parse_binary_memory(&out, BinaryUpload::Lldb),
                Ok(data.to_vec())
            );
        }
    }

    #[test]
    fn file_replies_carry_errors_and_attachments() {
        for (body, reply) in [
            (
                &b"F-1,2"[..],
                FileReply {
                    result: -1,
                    errno: Some(2),
                    attachment: None,
                },
            ),
            (
                b"F3;a}]b",
                FileReply {
                    result: 3,
                    errno: None,
                    attachment: Some(b"a}b".to_vec()),
                },
            ),
            (
                b"F0;",
                FileReply {
                    result: 0,
                    errno: None,
                    attachment: Some(Vec::new()),
                },
            ),
        ] {
            assert_eq!(FileReply::parse(body), Ok(reply.clone()));
            let mut out = Vec::new();
            reply.write(&mut out);
            assert_eq!(out, body);
        }
        assert_eq!(
            FileReply::parse(b"F-8000000000000000").map(|reply| reply.result),
            Ok(i64::MIN)
        );
        assert!(FileReply::parse(b"F8000000000000000").is_err());
        assert!(FileReply::parse(b"F").is_err());

        assert_eq!(FileReply::parse(b"F-1,2").unwrap().result(), Err(2));
        assert_eq!(
            FileReply::parse(b"F-1").unwrap().result(),
            Err(errno::EUNKNOWN)
        );
        assert_eq!(FileReply::parse(b"F1f;").unwrap().result(), Ok(0x1f));
        let mut out = Vec::new();
        FileReply::failure(errno::ENOENT).write(&mut out);
        assert_eq!(out, b"F-1,2");
        out.clear();
        FileReply::success(5).write(&mut out);
        assert_eq!(out, b"F5");
    }

    /// GDB reads `fstat`'s attachment as its own big-endian `struct
    /// fio_stat`: the size at byte 28, the mode at byte 8.
    #[test]
    fn file_stats_are_gdbs_big_endian_layout() {
        let stat = FileStat {
            mode: FileStat::REGULAR
                | FileStat::OWNER_READ
                | FileStat::GROUP_READ
                | FileStat::OTHERS_READ,
            links: 1,
            size: 0x0102_0304_0506,
            block_size: 4096,
            blocks: 3,
            modified: 7,
            ..FileStat::default()
        };
        let mut bytes = Vec::new();
        stat.write(&mut bytes);
        assert_eq!(bytes.len(), FileStat::SIZE);
        assert_eq!(bytes[8..12], [0, 0, 0x81, 0x24]);
        assert_eq!(bytes[28..36], [0, 0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(bytes[56..60], [0, 0, 0, 7]);
        assert_eq!(FileStat::parse(&bytes), Ok(stat));
        assert!(FileStat::parse(&bytes[1..]).is_err());

        let reply = FileReply {
            result: 0,
            errno: None,
            attachment: Some(bytes),
        };
        let mut out = Vec::new();
        reply.write(&mut out);
        let attachment = FileReply::parse(&out).unwrap().attachment.unwrap();
        assert_eq!(FileStat::parse(&attachment), Ok(stat));
    }

    #[test]
    fn a_window_fits_the_read_once_escaped() {
        let object = b"a}b#c";
        let chunks: Vec<(bool, Vec<u8>)> =
            [(0, 2), (1, 2), (2, 3), (3, 3), (5, 9), (99, 9), (1, 1)]
                .into_iter()
                .map(|(offset, length)| XferChunk::window(object, offset, length))
                .map(|chunk| (chunk.more, chunk.data))
                .collect();
        assert_eq!(
            chunks,
            [
                (true, b"a".to_vec()),
                (true, b"}".to_vec()),
                (true, b"b#".to_vec()),
                (false, b"#c".to_vec()),
                (false, Vec::new()),
                (false, Vec::new()),
                (true, b"}".to_vec()),
            ]
        );
        // A client reading on until `l` gets the whole object back.
        let (mut offset, mut whole) = (0, Vec::new());
        loop {
            let chunk = XferChunk::window(object, offset, 3);
            let mut reply = Vec::new();
            chunk.write(&mut reply);
            assert!(reply.len() <= 4, "{reply:?}");
            let read = XferChunk::parse(&reply).unwrap();
            offset += u64::try_from(read.data.len()).unwrap();
            whole.extend_from_slice(&read.data);
            if !read.more {
                break;
            }
        }
        assert_eq!(whole, object);
    }

    #[test]
    fn a_thread_lister_reads_parts_until_the_end() {
        let mut lister = ThreadLister::new(4);
        assert_eq!(lister.next(), Some(Request::FirstThreads));
        assert_eq!(lister.feed(b"mp1.1,p1.2"), Ok(false));
        assert_eq!(lister.next(), Some(Request::NextThreads));
        assert_eq!(lister.feed(b"mp1.3"), Ok(false));
        assert_eq!(lister.feed(b"l"), Ok(true));
        assert_eq!(lister.next(), None);
        assert_eq!(lister.feed(b"mp1.4"), Ok(true));
        let threads: Vec<ThreadId> = [&b"p1.1"[..], b"p1.2", b"p1.3"]
            .into_iter()
            .map(|id| ThreadId::parse(id).unwrap())
            .collect();
        assert_eq!(lister.finish(), threads);
    }

    #[test]
    fn a_thread_lister_stops_a_list_that_never_ends() {
        let mut lister = ThreadLister::new(3);
        assert_eq!(lister.feed(b"m1"), Ok(false));
        assert_eq!(lister.feed(b"m2"), Ok(false));
        assert_eq!(lister.next(), Some(Request::NextThreads));
        assert_eq!(lister.feed(b"m3"), Err(XferError::TooLong { limit: 3 }));
        assert_eq!(lister.next(), None);
        // The last part allowed may end the list.
        let mut lister = ThreadLister::new(1);
        assert_eq!(lister.feed(b"l"), Ok(true));
        assert_eq!(lister.finish(), []);
        assert_eq!(ThreadLister::new(0).next(), None);

        for (reply, error) in [
            (&b""[..], Unexpected::Unsupported),
            (b"E01", Unexpected::Error(ErrorCode::Number(1))),
            (b"OK", Unexpected::Ok),
        ] {
            assert_eq!(
                ThreadLister::new(4).feed(reply),
                Err(XferError::Unexpected(error))
            );
        }
        // A part that does not read adds none of its threads.
        let mut lister = ThreadLister::new(4);
        assert_eq!(lister.feed(b"m1"), Ok(false));
        for reply in [&b"m"[..], b"m2,zz", b"l1", b"x"] {
            assert_eq!(
                lister.feed(reply),
                Err(XferError::Malformed(ThreadList::parse(reply).unwrap_err()))
            );
        }
        assert_eq!(lister.finish(), [ThreadId::parse(b"1").unwrap()]);
    }

    #[test]
    fn capacities_fit_the_packet_size_and_no_more() {
        for size in [1, 2, 3, 18, 19, 64, 65, 0x4000, 0x4001] {
            // `O` and hexadecimal, at the capacity and one byte past it.
            let digits = hex_capacity(size);
            let mut output = b"O".to_vec();
            hex::write_bytes(&mut output, &b"\xff".repeat(digits));
            assert!(output.len() <= size, "{size}");
            assert!(output.len() + 2 > size, "{size}");

            // `x` in GDB's way, every byte escaped.
            let binary = binary_capacity(size, 1);
            let mut memory = Vec::new();
            write_binary_memory(&mut memory, &b"#".repeat(binary), BinaryUpload::Gdb);
            assert!(memory.len() <= size, "{size}");
            assert!(memory.len() + 2 > size, "{size}");
        }

        // A `vFile:pread` reply of as many bytes as the capacity allows
        // after its longest header, every byte escaped, fits.
        let pread = |count: usize| {
            let mut reply = Vec::new();
            FileReply {
                result: i64::try_from(count).unwrap(),
                errno: None,
                attachment: Some(b"}".repeat(count)),
            }
            .write(&mut reply);
            reply
        };
        for size in [18, 19, 0x4000, 0x4001, 1 << 20] {
            assert!(pread(binary_capacity(size, 18)).len() <= size, "{size}");
        }
        // As many bytes as the packet size does not.
        assert!(pread(0x4000).len() > 0x4000);
    }
}
