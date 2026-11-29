//! Requests: what a client sends, parsed by a server ([`Request::parse`])
//! and written by a client ([`Request::write`]). A request the crate does
//! not know is [`Request::Unknown`], which a server answers with the empty
//! reply.

use alloc::vec::Vec;

use crate::features::{self, Feature};
use crate::frame::{escape, unescape};
use crate::reply::Expect;
use crate::thread::{Id, ThreadId};
use crate::{Malformed, hex, rsplit_once, split_once, text};

/// A request.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// `qSupported`, with the client's features.
    Supported(Vec<Feature<'a>>),
    /// `QStartNoAckMode`: no more `+` and `-` after the reply.
    StartNoAckMode,
    /// `QPassSignals`: the signals (by GDB's numbers, [`signal`](crate::signal))
    /// the server gives the program at once, without stopping; none if
    /// empty.
    PassSignals(Vec<u8>),
    /// `QProgramSignals`: the signals the program may be given when it
    /// is resumed with one; any if the request was never sent, none if
    /// empty.
    ProgramSignals(Vec<u8>),
    /// `QDisableRandomization`: whether a program the server starts from
    /// now runs without address space randomization.
    DisableRandomization(bool),
    /// `?`: why the target stopped (a stop reply).
    HaltReason,
    /// `g`: every register.
    ReadRegisters,
    /// `G`: every register's bytes, in the target description's order.
    WriteRegisters(Vec<u8>),
    /// `p`: one register, by its number in the target description.
    ReadRegister(u64),
    /// `P`: one register's bytes.
    WriteRegister {
        /// The register's number.
        number: u64,
        /// Its bytes.
        value: Vec<u8>,
    },
    /// `m`: `length` bytes at `address`.
    ReadMemory {
        /// The first byte's address.
        address: u64,
        /// How many bytes.
        length: u64,
    },
    /// `M`: `data` written at `address`.
    WriteMemory {
        /// The first byte's address.
        address: u64,
        /// The bytes.
        data: Vec<u8>,
    },
    /// `x`: `length` bytes at `address`, the reply binary
    /// ([`parse_binary_memory`](crate::reply::parse_binary_memory)).
    ReadMemoryBinary {
        /// The first byte's address.
        address: u64,
        /// How many bytes.
        length: u64,
    },
    /// `X`: `data` written at `address`, sent as binary data.
    WriteMemoryBinary {
        /// The first byte's address.
        address: u64,
        /// The bytes.
        data: Vec<u8>,
    },
    /// `Z`: a breakpoint or watchpoint set.
    InsertBreakpoint(Breakpoint<'a>),
    /// `z`: a breakpoint or watchpoint removed.
    RemoveBreakpoint(Breakpoint<'a>),
    /// `vCont?`: which `vCont` actions the server supports.
    SupportedActions,
    /// `vCont`: resume, each action for the threads it names, the first
    /// that applies to a thread winning.
    Resume(Vec<ThreadAction>),
    /// `c`: continue, at an address if given.
    Continue(Option<u64>),
    /// `s`: step one instruction, at an address if given.
    Step(Option<u64>),
    /// `C`: continue with a signal, at an address if given.
    ContinueSignal {
        /// The signal the program is given, by GDB's number
        /// ([`signal`](crate::signal)).
        signal: u8,
        /// Where to continue.
        address: Option<u64>,
    },
    /// `S`: step one instruction with a signal, at an address if given.
    StepSignal {
        /// The signal the program is given, by GDB's number.
        signal: u8,
        /// Where to step.
        address: Option<u64>,
    },
    /// `bc`: continue backwards, on a target that records or replays its
    /// execution.
    ReverseContinue,
    /// `bs`: step one instruction backwards.
    ReverseStep,
    /// `H`: the thread later requests of a kind apply to.
    SetThread {
        /// Which requests.
        op: ThreadOp,
        /// The thread.
        thread: ThreadId,
    },
    /// `qfThreadInfo`: the first part of the thread list.
    FirstThreads,
    /// `qsThreadInfo`: the next part of the thread list.
    NextThreads,
    /// `qC`: the current thread.
    CurrentThread,
    /// `T`: whether a thread is alive.
    ThreadAlive(ThreadId),
    /// `qXfer:object:read:annex:offset,length`: a part of an object.
    XferRead(XferRead<'a>),
    /// `qRcmd`: a command for the server (gdb's `monitor`), decoded.
    Monitor(Vec<u8>),
    /// `qOffsets`: where the program's sections were loaded.
    Offsets,
    /// `qAttached`: whether the server attached to the process (given, or
    /// the current one) rather than started it.
    Attached(Option<Id>),
    /// `D`: detach, from a process if given.
    Detach(Option<Id>),
    /// `k`: kill.
    Kill,
    /// `vMustReplyEmpty`: a request every server must not know.
    MustReplyEmpty,
    /// `!`: extended mode, in which the client may attach to and run
    /// processes and the server keeps serving after one ends.
    ExtendedMode,
    /// `vAttach`: attach to a process (GDB's `attach` in extended mode);
    /// the reply is a stop reply.
    Attach(u64),
    /// `vKill`: kill a process (GDB's `kill` in extended mode); the reply
    /// is `OK` or an error.
    KillProcess(u64),
    /// `qGetTIBAddr`: where a thread's Windows thread information block
    /// (its TEB) is; the reply is the address in hexadecimal.
    TibAddress(ThreadId),
    /// `qHostInfo` (LLDB): what the target is; the reply is
    /// [`KeyValues`](crate::lldb::KeyValues).
    HostInfo,
    /// `qProcessInfo` (LLDB): what the process being debugged is; the reply
    /// is [`KeyValues`](crate::lldb::KeyValues).
    ProcessInfo,
    /// `qMemoryRegionInfo` (LLDB): the region an address is in; the reply
    /// is a [`MemoryRegion`](crate::lldb::MemoryRegion).
    MemoryRegionInfo(u64),
    /// `qThreadStopInfo` (LLDB): why a thread, by its number, stopped; the
    /// reply is a stop reply for it.
    ThreadStopInfo(u64),
    /// `qWatchpointSupportInfo` (LLDB): how many watchpoints the target
    /// can set; the reply is [`KeyValues`](crate::lldb::KeyValues) with
    /// `num`.
    WatchpointSupportInfo,
    /// `vFile`: a file operation on the server's side (host I/O).
    File(FileRequest),
    /// A request the crate does not know: its body.
    Unknown(&'a [u8]),
}

/// Which requests an `H` request sets the thread of.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadOp {
    /// `g`: registers and memory.
    General,
    /// `c`: the legacy `c` and `s`.
    Resume,
}

/// What a `Z` or `z` request sets or removes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakpointType {
    /// `0`: a software breakpoint.
    Software,
    /// `1`: a hardware breakpoint.
    Hardware,
    /// `2`: a watchpoint on writes.
    WriteWatch,
    /// `3`: a watchpoint on reads.
    ReadWatch,
    /// `4`: a watchpoint on any access.
    AccessWatch,
}

/// A breakpoint or watchpoint, as `Z` and `z` give it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breakpoint<'a> {
    /// What it is.
    pub ty: BreakpointType,
    /// Where.
    pub address: u64,
    /// The target's kind of it: for a breakpoint, usually the size of the
    /// instruction it replaces; for a watchpoint, the bytes watched.
    pub kind: u64,
    /// Conditions and commands after `;`, as sent (none: empty).
    pub rest: &'a [u8],
}

/// A `vCont` action.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// `c`: continue.
    Continue,
    /// `C`: continue with a signal.
    ContinueSignal(u8),
    /// `s`: step.
    Step,
    /// `S`: step with a signal.
    StepSignal(u8),
    /// `t`: stop.
    Stop,
    /// `r`: step while the program counter stays in `[start, end)`.
    RangeStep {
        /// The range's first address.
        start: u64,
        /// The address after the range.
        end: u64,
    },
}

/// The letter of a `vCont` action, as `vCont?` lists them.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    /// `c`.
    Continue,
    /// `C`.
    ContinueSignal,
    /// `s`.
    Step,
    /// `S`.
    StepSignal,
    /// `t`.
    Stop,
    /// `r`.
    RangeStep,
}

impl ActionKind {
    /// Every kind, in the order `vCont?` lists them.
    pub const ALL: [Self; 6] = [
        Self::Continue,
        Self::ContinueSignal,
        Self::Step,
        Self::StepSignal,
        Self::Stop,
        Self::RangeStep,
    ];

    /// Its letter.
    pub fn letter(self) -> u8 {
        match self {
            Self::Continue => b'c',
            Self::ContinueSignal => b'C',
            Self::Step => b's',
            Self::StepSignal => b'S',
            Self::Stop => b't',
            Self::RangeStep => b'r',
        }
    }

    /// The kind of `letter`.
    pub fn of_letter(letter: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.letter() == letter)
    }
}

impl Action {
    /// Its kind.
    pub fn kind(self) -> ActionKind {
        match self {
            Self::Continue => ActionKind::Continue,
            Self::ContinueSignal(_) => ActionKind::ContinueSignal,
            Self::Step => ActionKind::Step,
            Self::StepSignal(_) => ActionKind::StepSignal,
            Self::Stop => ActionKind::Stop,
            Self::RangeStep { .. } => ActionKind::RangeStep,
        }
    }

    /// The action without its signal: `C` as `c`, `S` as `s`, the others
    /// as they are.
    #[must_use]
    pub fn without_signal(self) -> Self {
        match self {
            Self::ContinueSignal(_) => Self::Continue,
            Self::StepSignal(_) => Self::Step,
            Self::Continue | Self::Step | Self::Stop | Self::RangeStep { .. } => self,
        }
    }
}

/// A `vCont` action and the threads it applies to (none: every thread no
/// earlier action named).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadAction {
    /// The action.
    pub action: Action,
    /// The threads.
    pub thread: Option<ThreadId>,
}

/// A `qXfer` read: `length` bytes from `offset` of `object` (with
/// `annex`, which names one of the object's kind: `target.xml` of
/// `features`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XferRead<'a> {
    /// The object: `features`, `libraries`, `memory-map`, `threads`...
    pub object: &'a str,
    /// Which one (empty for most objects).
    pub annex: &'a str,
    /// Where to read from.
    pub offset: u64,
    /// How many bytes, at most.
    pub length: u64,
}

impl<'a> Request<'a> {
    /// The request `body` (a packet's body, runs expanded) is.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it is a request the crate knows whose fields do not
    /// read; a server answers it with an error.
    pub fn parse(body: &'a [u8]) -> Result<Self, Malformed> {
        if let Some(request) = Self::exact(body) {
            return Ok(request);
        }
        if let Some((&letter, rest)) = body.split_first()
            && let Some(request) = Self::lettered(letter, rest)?
        {
            return Ok(request);
        }
        Self::named(body)
    }

    /// The requests that are a whole body.
    fn exact(body: &[u8]) -> Option<Self> {
        Some(match body {
            b"?" => Self::HaltReason,
            b"g" => Self::ReadRegisters,
            b"c" => Self::Continue(None),
            b"s" => Self::Step(None),
            b"bc" => Self::ReverseContinue,
            b"bs" => Self::ReverseStep,
            b"D" => Self::Detach(None),
            b"k" => Self::Kill,
            b"qC" => Self::CurrentThread,
            b"qfThreadInfo" => Self::FirstThreads,
            b"qsThreadInfo" => Self::NextThreads,
            b"qOffsets" => Self::Offsets,
            b"qAttached" => Self::Attached(None),
            b"qSupported" => Self::Supported(Vec::new()),
            b"QStartNoAckMode" => Self::StartNoAckMode,
            b"vCont?" => Self::SupportedActions,
            b"vMustReplyEmpty" => Self::MustReplyEmpty,
            b"!" => Self::ExtendedMode,
            b"qHostInfo" => Self::HostInfo,
            b"qProcessInfo" => Self::ProcessInfo,
            b"qWatchpointSupportInfo" | b"qWatchpointSupportInfo:" => Self::WatchpointSupportInfo,
            _ => return None,
        })
    }

    /// The requests of one letter and their fields.
    fn lettered(letter: u8, rest: &'a [u8]) -> Result<Option<Self>, Malformed> {
        Ok(Some(match letter {
            b'G' => {
                let mut value = Vec::new();
                hex::read_bytes(&mut value, rest)?;
                Self::WriteRegisters(value)
            }
            b'p' => Self::ReadRegister(hex::read_number(rest)?),
            b'P' => {
                let (number, bytes) = split_once(rest, b'=').ok_or(Malformed("P request"))?;
                let mut value = Vec::new();
                hex::read_bytes(&mut value, bytes)?;
                Self::WriteRegister {
                    number: hex::read_number(number)?,
                    value,
                }
            }
            b'm' => {
                let (address, length) = range(rest)?;
                Self::ReadMemory { address, length }
            }
            b'x' => {
                // LLDB writes its numbers with `0x`, which GDB does not.
                let (address, length) = split_once(rest, b',').ok_or(Malformed("address range"))?;
                Self::ReadMemoryBinary {
                    address: hex::read_number(strip_0x(address))?,
                    length: hex::read_number(strip_0x(length))?,
                }
            }
            b'X' => {
                let (range_part, escaped) = split_once(rest, b':').ok_or(Malformed("X request"))?;
                let (address, length) = range(range_part)?;
                let mut data = Vec::new();
                unescape(&mut data, escaped).map_err(|_| Malformed("X request"))?;
                if u64::try_from(data.len()) != Ok(length) {
                    return Err(Malformed("X request"));
                }
                Self::WriteMemoryBinary { address, data }
            }
            b'M' => {
                let (range_part, bytes) = split_once(rest, b':').ok_or(Malformed("M request"))?;
                let (address, length) = range(range_part)?;
                let mut data = Vec::new();
                hex::read_bytes(&mut data, bytes)?;
                if u64::try_from(data.len()) != Ok(length) {
                    return Err(Malformed("M request"));
                }
                Self::WriteMemory { address, data }
            }
            b'Z' => Self::InsertBreakpoint(Breakpoint::parse(rest)?),
            b'z' => Self::RemoveBreakpoint(Breakpoint::parse(rest)?),
            b'H' => {
                let (&op, thread) = rest.split_first().ok_or(Malformed("H request"))?;
                let op = match op {
                    b'g' => ThreadOp::General,
                    b'c' => ThreadOp::Resume,
                    _ => return Err(Malformed("H request")),
                };
                Self::SetThread {
                    op,
                    thread: ThreadId::parse(thread)?,
                }
            }
            b'T' => Self::ThreadAlive(ThreadId::parse(rest)?),
            b'c' => Self::Continue(Some(hex::read_number(rest)?)),
            b's' => Self::Step(Some(hex::read_number(rest)?)),
            b'C' => {
                let (signal, address) = signal_resume(rest)?;
                Self::ContinueSignal { signal, address }
            }
            b'S' => {
                let (signal, address) = signal_resume(rest)?;
                Self::StepSignal { signal, address }
            }
            b'D' => {
                let process = rest.strip_prefix(b";").ok_or(Malformed("D request"))?;
                Self::Detach(Some(Id::parse(process)?))
            }
            _ => return Ok(None),
        }))
    }

    /// The requests with a name and their fields; else unknown.
    fn named(body: &'a [u8]) -> Result<Self, Malformed> {
        if let Some(list) = body.strip_prefix(b"qSupported:") {
            return Ok(Self::Supported(features::parse_list(list)?));
        }
        if let Some(list) = body.strip_prefix(b"QPassSignals:") {
            return read_signals(list).map(Self::PassSignals);
        }
        if let Some(list) = body.strip_prefix(b"QProgramSignals:") {
            return read_signals(list).map(Self::ProgramSignals);
        }
        if let Some(value) = body.strip_prefix(b"QDisableRandomization:") {
            return match value {
                b"1" => Ok(Self::DisableRandomization(true)),
                b"0" => Ok(Self::DisableRandomization(false)),
                _ => Err(Malformed("QDisableRandomization request")),
            };
        }
        if let Some(actions) = body.strip_prefix(b"vCont;") {
            return actions
                .split(|&byte| byte == b';')
                .map(ThreadAction::parse)
                .collect::<Result<Vec<_>, _>>()
                .map(Self::Resume);
        }
        if let Some(rest) = body.strip_prefix(b"qXfer:")
            && let Some(read) = XferRead::parse(rest)?
        {
            return Ok(Self::XferRead(read));
        }
        if let Some(command) = body.strip_prefix(b"qRcmd,") {
            let mut decoded = Vec::new();
            hex::read_bytes(&mut decoded, command)?;
            return Ok(Self::Monitor(decoded));
        }
        if let Some(process) = body.strip_prefix(b"qAttached:") {
            return Ok(Self::Attached(Some(Id::parse(process)?)));
        }
        if let Some(process) = body.strip_prefix(b"vAttach;") {
            return Ok(Self::Attach(hex::read_number(process)?));
        }
        if let Some(process) = body.strip_prefix(b"vKill;") {
            return Ok(Self::KillProcess(hex::read_number(process)?));
        }
        if let Some(thread) = body.strip_prefix(b"qGetTIBAddr:") {
            return Ok(Self::TibAddress(ThreadId::parse(thread)?));
        }
        if let Some(thread) = body.strip_prefix(b"qThreadStopInfo") {
            return Ok(Self::ThreadStopInfo(hex::read_number(thread)?));
        }
        if let Some(address) = body.strip_prefix(b"qMemoryRegionInfo:") {
            return Ok(Self::MemoryRegionInfo(hex::read_number(address)?));
        }
        if let Some(rest) = body.strip_prefix(b"vFile:")
            && let Some(file) = FileRequest::parse(rest)?
        {
            return Ok(Self::File(file));
        }
        Ok(Self::Unknown(body))
    }

    /// Appends the request's body.
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Supported(list) => {
                out.extend_from_slice(b"qSupported");
                if !list.is_empty() {
                    out.push(b':');
                    features::write_list(out, list);
                }
            }
            Self::StartNoAckMode => out.extend_from_slice(b"QStartNoAckMode"),
            Self::PassSignals(signals) => write_signals(out, b"QPassSignals:", signals),
            Self::ProgramSignals(signals) => write_signals(out, b"QProgramSignals:", signals),
            Self::DisableRandomization(on) => write_flag(out, b"QDisableRandomization:", *on),
            Self::HaltReason => out.push(b'?'),
            Self::ReadRegisters => out.push(b'g'),
            Self::WriteRegisters(value) => write_hex(out, b"G", value),
            Self::ReadRegister(number) => write_numbered(out, b"p", *number),
            Self::WriteRegister { number, value } => {
                out.push(b'P');
                hex::write_number(out, *number);
                out.push(b'=');
                hex::write_bytes(out, value);
            }
            Self::ReadMemory { address, length } => {
                out.push(b'm');
                write_range(out, *address, *length);
            }
            Self::WriteMemory { address, data } => {
                out.push(b'M');
                write_range(out, *address, u64::try_from(data.len()).unwrap_or(u64::MAX));
                out.push(b':');
                hex::write_bytes(out, data);
            }
            Self::ReadMemoryBinary { address, length } => {
                out.push(b'x');
                write_range(out, *address, *length);
            }
            Self::WriteMemoryBinary { address, data } => {
                out.push(b'X');
                write_range(out, *address, u64::try_from(data.len()).unwrap_or(u64::MAX));
                out.push(b':');
                escape(out, data);
            }
            Self::InsertBreakpoint(breakpoint) => {
                out.push(b'Z');
                breakpoint.write(out);
            }
            Self::RemoveBreakpoint(breakpoint) => {
                out.push(b'z');
                breakpoint.write(out);
            }
            Self::SupportedActions => out.extend_from_slice(b"vCont?"),
            Self::Resume(actions) => {
                out.extend_from_slice(b"vCont");
                for action in actions {
                    out.push(b';');
                    action.write(out);
                }
            }
            Self::Continue(address) => write_resume(out, b'c', *address),
            Self::Step(address) => write_resume(out, b's', *address),
            Self::ContinueSignal { signal, address } => {
                write_signal_resume(out, b'C', *signal, *address);
            }
            Self::StepSignal { signal, address } => {
                write_signal_resume(out, b'S', *signal, *address);
            }
            Self::ReverseContinue => out.extend_from_slice(b"bc"),
            Self::ReverseStep => out.extend_from_slice(b"bs"),
            Self::SetThread { op, thread } => {
                out.push(b'H');
                out.push(match op {
                    ThreadOp::General => b'g',
                    ThreadOp::Resume => b'c',
                });
                thread.write(out);
            }
            Self::FirstThreads => out.extend_from_slice(b"qfThreadInfo"),
            Self::NextThreads => out.extend_from_slice(b"qsThreadInfo"),
            Self::CurrentThread => out.extend_from_slice(b"qC"),
            Self::ThreadAlive(thread) => write_thread(out, b"T", thread),
            Self::XferRead(read) => read.write(out),
            Self::Monitor(command) => write_hex(out, b"qRcmd,", command),
            Self::Offsets => out.extend_from_slice(b"qOffsets"),
            Self::Attached(process) => write_process(out, b"qAttached", b':', *process),
            Self::Detach(process) => write_process(out, b"D", b';', *process),
            Self::Kill => out.push(b'k'),
            Self::MustReplyEmpty => out.extend_from_slice(b"vMustReplyEmpty"),
            Self::ExtendedMode => out.push(b'!'),
            Self::Attach(process) => write_numbered(out, b"vAttach;", *process),
            Self::KillProcess(process) => write_numbered(out, b"vKill;", *process),
            Self::TibAddress(thread) => write_thread(out, b"qGetTIBAddr:", thread),
            Self::ThreadStopInfo(thread) => write_numbered(out, b"qThreadStopInfo", *thread),
            // LLDB writes it with the colon.
            Self::WatchpointSupportInfo => out.extend_from_slice(b"qWatchpointSupportInfo:"),
            Self::HostInfo => out.extend_from_slice(b"qHostInfo"),
            Self::ProcessInfo => out.extend_from_slice(b"qProcessInfo"),
            Self::MemoryRegionInfo(address) => write_numbered(out, b"qMemoryRegionInfo:", *address),
            Self::File(file) => file.write(out),
            Self::Unknown(body) => out.extend_from_slice(body),
        }
    }

    /// What the reply to the request is, by GDB's manual; a client waits
    /// for it and checks it with [`Expect::check`].
    ///
    /// - [`Expect::Ok`]: the requests that set something (`G`, `P`, `M`,
    ///   `X`, `Z`, `z`, `H`, `T`, `D`, `!`, `vKill` and the `Q` requests),
    ///   and `qRcmd` after its console output. A server may answer `qRcmd`
    ///   with the command's output in hexadecimal instead of `OK`, which
    ///   the check gives as [`Unexpected::Data`](crate::reply::Unexpected::Data).
    /// - [`Expect::Data`]: the requests that read something, LLDB's
    ///   included, and a request the crate does not know. In LLDB's way,
    ///   `x` answers a read of nothing with `OK`, which the check gives as
    ///   [`Unexpected::Ok`](crate::reply::Unexpected::Ok).
    /// - [`Expect::Stop`]: `?`, `vAttach`, `vRun` (unknown to the crate)
    ///   and `qThreadStopInfo`; the resumes (`c`, `s`, `C`, `S`, `bc`,
    ///   `bs`, `vCont`) once the target stops, in all-stop mode.
    /// - [`Expect::Nothing`]: `k`, which a server need not answer, and
    ///   `vMustReplyEmpty`, which it answers with the empty reply.
    pub fn expects(&self) -> Expect {
        match self {
            Self::Unknown(body) if body.starts_with(b"vRun;") => Expect::Stop,
            Self::StartNoAckMode
            | Self::PassSignals(_)
            | Self::ProgramSignals(_)
            | Self::DisableRandomization(_)
            | Self::WriteRegisters(_)
            | Self::WriteRegister { .. }
            | Self::WriteMemory { .. }
            | Self::WriteMemoryBinary { .. }
            | Self::InsertBreakpoint(_)
            | Self::RemoveBreakpoint(_)
            | Self::SetThread { .. }
            | Self::ThreadAlive(_)
            | Self::Monitor(_)
            | Self::Detach(_)
            | Self::ExtendedMode
            | Self::KillProcess(_) => Expect::Ok,
            Self::Supported(_)
            | Self::ReadRegisters
            | Self::ReadRegister(_)
            | Self::ReadMemory { .. }
            | Self::ReadMemoryBinary { .. }
            | Self::SupportedActions
            | Self::FirstThreads
            | Self::NextThreads
            | Self::CurrentThread
            | Self::XferRead(_)
            | Self::Offsets
            | Self::Attached(_)
            | Self::TibAddress(_)
            | Self::HostInfo
            | Self::ProcessInfo
            | Self::MemoryRegionInfo(_)
            | Self::WatchpointSupportInfo
            | Self::File(_)
            | Self::Unknown(_) => Expect::Data,
            Self::HaltReason
            | Self::Resume(_)
            | Self::Continue(_)
            | Self::Step(_)
            | Self::ContinueSignal { .. }
            | Self::StepSignal { .. }
            | Self::ReverseContinue
            | Self::ReverseStep
            | Self::Attach(_)
            | Self::ThreadStopInfo(_) => Expect::Stop,
            Self::Kill | Self::MustReplyEmpty => Expect::Nothing,
        }
    }

    /// Whether a console output packet (`O`) the server sends before the
    /// reply is output ([`StopReply::Output`](crate::stop::StopReply::Output)).
    /// Not for `x`, whose reply in LLDB's way is the bytes alone and may
    /// begin with `O`.
    pub fn takes_output(&self) -> bool {
        !matches!(self, Self::ReadMemoryBinary { .. })
    }

    /// Whether the request resumes the target (`c`, `s`, `C`, `S`, `bc`,
    /// `bs`, `vCont`): no reply comes until the target stops, and a client
    /// sends nothing but the interrupt byte meanwhile. [`Expect::Stop`]
    /// also covers requests answered at once with a stop reply (`?`,
    /// `vAttach`), which do not resume it.
    pub fn resumes(&self) -> bool {
        matches!(
            self,
            Self::Continue(_)
                | Self::Step(_)
                | Self::Resume(_)
                | Self::ContinueSignal { .. }
                | Self::StepSignal { .. }
                | Self::ReverseContinue
                | Self::ReverseStep
        )
    }

    /// The request's name as GDB's manual writes it, for messages: `m`,
    /// `Hc`, `Z1`, `vCont?`, `QPassSignals`, `vFile:open`, `qXfer`... A
    /// request the crate does not know is `unknown`; its name as sent is
    /// [`Request::unknown_name`].
    pub fn name(&self) -> &'static str {
        match self {
            Self::Supported(_) => "qSupported",
            Self::StartNoAckMode => "QStartNoAckMode",
            Self::PassSignals(_) => "QPassSignals",
            Self::ProgramSignals(_) => "QProgramSignals",
            Self::DisableRandomization(_) => "QDisableRandomization",
            Self::HaltReason => "?",
            Self::ReadRegisters => "g",
            Self::WriteRegisters(_) => "G",
            Self::ReadRegister(_) => "p",
            Self::WriteRegister { .. } => "P",
            Self::ReadMemory { .. } => "m",
            Self::WriteMemory { .. } => "M",
            Self::ReadMemoryBinary { .. } => "x",
            Self::WriteMemoryBinary { .. } => "X",
            Self::InsertBreakpoint(breakpoint) => breakpoint_name(true, breakpoint.ty),
            Self::RemoveBreakpoint(breakpoint) => breakpoint_name(false, breakpoint.ty),
            Self::SupportedActions => "vCont?",
            Self::Resume(_) => "vCont",
            Self::Continue(_) => "c",
            Self::Step(_) => "s",
            Self::ContinueSignal { .. } => "C",
            Self::StepSignal { .. } => "S",
            Self::ReverseContinue => "bc",
            Self::ReverseStep => "bs",
            Self::SetThread {
                op: ThreadOp::General,
                ..
            } => "Hg",
            Self::SetThread {
                op: ThreadOp::Resume,
                ..
            } => "Hc",
            Self::FirstThreads => "qfThreadInfo",
            Self::NextThreads => "qsThreadInfo",
            Self::CurrentThread => "qC",
            Self::ThreadAlive(_) => "T",
            Self::XferRead(_) => "qXfer",
            Self::Monitor(_) => "qRcmd",
            Self::Offsets => "qOffsets",
            Self::Attached(_) => "qAttached",
            Self::Detach(_) => "D",
            Self::Kill => "k",
            Self::MustReplyEmpty => "vMustReplyEmpty",
            Self::ExtendedMode => "!",
            Self::Attach(_) => "vAttach",
            Self::KillProcess(_) => "vKill",
            Self::TibAddress(_) => "qGetTIBAddr",
            Self::HostInfo => "qHostInfo",
            Self::ProcessInfo => "qProcessInfo",
            Self::MemoryRegionInfo(_) => "qMemoryRegionInfo",
            Self::ThreadStopInfo(_) => "qThreadStopInfo",
            Self::WatchpointSupportInfo => "qWatchpointSupportInfo",
            Self::File(file) => file.name(),
            Self::Unknown(_) => "unknown",
        }
    }

    /// The name of a request the crate does not know, as sent: its body
    /// up to the first `:`, `;` or `,`, as much of that as is UTF-8.
    /// `None` for a request the crate knows ([`Request::name`]).
    pub fn unknown_name(&self) -> Option<&'a str> {
        let Self::Unknown(body) = self else {
            return None;
        };
        Some(name_in_body(body))
    }
}

/// `Z` or `z` (as `insert` says) and the type's digit.
fn breakpoint_name(insert: bool, ty: BreakpointType) -> &'static str {
    match (insert, ty) {
        (true, BreakpointType::Software) => "Z0",
        (true, BreakpointType::Hardware) => "Z1",
        (true, BreakpointType::WriteWatch) => "Z2",
        (true, BreakpointType::ReadWatch) => "Z3",
        (true, BreakpointType::AccessWatch) => "Z4",
        (false, BreakpointType::Software) => "z0",
        (false, BreakpointType::Hardware) => "z1",
        (false, BreakpointType::WriteWatch) => "z2",
        (false, BreakpointType::ReadWatch) => "z3",
        (false, BreakpointType::AccessWatch) => "z4",
    }
}

/// The name of a request the crate does not know: `body` up to the first
/// `:`, `;` or `,`, as much of that as is UTF-8.
fn name_in_body(body: &[u8]) -> &str {
    let end = body
        .iter()
        .position(|byte| matches!(byte, b':' | b';' | b','))
        .unwrap_or(body.len());
    let name = body.get(..end).unwrap_or_default();
    match core::str::from_utf8(name) {
        Ok(name) => name,
        Err(error) => name
            .get(..error.valid_up_to())
            .and_then(|valid| core::str::from_utf8(valid).ok())
            .unwrap_or_default(),
    }
}

/// `text` without a leading `0x` or `0X`.
fn strip_0x(text: &[u8]) -> &[u8] {
    text.strip_prefix(b"0x")
        .or_else(|| text.strip_prefix(b"0X"))
        .unwrap_or(text)
}

/// The signals a `QPassSignals` or `QProgramSignals` list names, `;`
/// between them, each in hexadecimal (GDB writes two digits, a server
/// reads any).
fn read_signals(list: &[u8]) -> Result<Vec<u8>, Malformed> {
    if list.is_empty() {
        return Ok(Vec::new());
    }
    list.split(|&byte| byte == b';')
        .map(hex::read_small)
        .collect()
}

/// Appends `name` and `signals`, two digits each, `;` between them.
fn write_signals(out: &mut Vec<u8>, name: &[u8], signals: &[u8]) {
    out.extend_from_slice(name);
    for (at, signal) in signals.iter().enumerate() {
        if at > 0 {
            out.push(b';');
        }
        hex::write_byte(out, *signal);
    }
}

/// Appends `name` and `flag` as `1` or `0`.
fn write_flag(out: &mut Vec<u8>, name: &[u8], flag: bool) {
    out.extend_from_slice(name);
    out.push(if flag { b'1' } else { b'0' });
}

/// `name`, and `separator` and the process if there is one.
fn write_process(out: &mut Vec<u8>, name: &[u8], separator: u8, process: Option<Id>) {
    out.extend_from_slice(name);
    if let Some(process) = process {
        out.push(separator);
        process.write(out);
    }
}

/// `name` and a number.
fn write_numbered(out: &mut Vec<u8>, name: &[u8], number: u64) {
    out.extend_from_slice(name);
    hex::write_number(out, number);
}

/// `name` and a thread id.
fn write_thread(out: &mut Vec<u8>, name: &[u8], thread: &ThreadId) {
    out.extend_from_slice(name);
    thread.write(out);
}

/// `address,length`.
fn range(text: &[u8]) -> Result<(u64, u64), Malformed> {
    let (address, length) = split_once(text, b',').ok_or(Malformed("address range"))?;
    Ok((hex::read_number(address)?, hex::read_number(length)?))
}

fn write_range(out: &mut Vec<u8>, address: u64, length: u64) {
    hex::write_number(out, address);
    out.push(b',');
    hex::write_number(out, length);
}

fn write_resume(out: &mut Vec<u8>, letter: u8, address: Option<u64>) {
    out.push(letter);
    if let Some(address) = address {
        hex::write_number(out, address);
    }
}

/// `sig[;addr]`, after `C` or `S`: the signal in two digits, and the
/// address if given.
fn signal_resume(text: &[u8]) -> Result<(u8, Option<u64>), Malformed> {
    let (signal, address) = match split_once(text, b';') {
        Some((signal, address)) => (signal, Some(hex::read_number(address)?)),
        None => (text, None),
    };
    Ok((hex::read_byte(signal)?, address))
}

fn write_signal_resume(out: &mut Vec<u8>, letter: u8, signal: u8, address: Option<u64>) {
    out.push(letter);
    hex::write_byte(out, signal);
    if let Some(address) = address {
        out.push(b';');
        hex::write_number(out, address);
    }
}

impl<'a> Breakpoint<'a> {
    /// `type,address,kind[;rest]`, after `Z` or `z`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a field is missing or not a number, or the type is
    /// not 0 to 4.
    pub fn parse(text: &'a [u8]) -> Result<Self, Malformed> {
        let (fields, rest) = split_once(text, b';').unwrap_or((text, &[]));
        let (ty, location) = split_once(fields, b',').ok_or(Malformed("breakpoint"))?;
        let (address, kind) = range(location).map_err(|_| Malformed("breakpoint"))?;
        let ty = match hex::read_number(ty) {
            Ok(0) => BreakpointType::Software,
            Ok(1) => BreakpointType::Hardware,
            Ok(2) => BreakpointType::WriteWatch,
            Ok(3) => BreakpointType::ReadWatch,
            Ok(4) => BreakpointType::AccessWatch,
            _ => return Err(Malformed("breakpoint type")),
        };
        Ok(Self {
            ty,
            address,
            kind,
            rest,
        })
    }

    /// Appends `type,address,kind[;rest]`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(match self.ty {
            BreakpointType::Software => b'0',
            BreakpointType::Hardware => b'1',
            BreakpointType::WriteWatch => b'2',
            BreakpointType::ReadWatch => b'3',
            BreakpointType::AccessWatch => b'4',
        });
        out.push(b',');
        write_range(out, self.address, self.kind);
        if !self.rest.is_empty() {
            out.push(b';');
            out.extend_from_slice(self.rest);
        }
    }
}

impl ThreadAction {
    /// One `vCont` action: its letter, its fields, and `:thread` if
    /// given.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the letter is not an action's or a field does not
    /// read.
    pub fn parse(text: &[u8]) -> Result<Self, Malformed> {
        let (action, thread) = match split_once(text, b':') {
            Some((action, thread)) => (action, Some(ThreadId::parse(thread)?)),
            None => (text, None),
        };
        let (&letter, fields) = action.split_first().ok_or(Malformed("vCont action"))?;
        let action = match (ActionKind::of_letter(letter), fields) {
            (Some(ActionKind::Continue), []) => Action::Continue,
            (Some(ActionKind::Step), []) => Action::Step,
            (Some(ActionKind::Stop), []) => Action::Stop,
            (Some(ActionKind::ContinueSignal), signal) => {
                Action::ContinueSignal(hex::read_byte(signal)?)
            }
            (Some(ActionKind::StepSignal), signal) => Action::StepSignal(hex::read_byte(signal)?),
            (Some(ActionKind::RangeStep), range_part) => {
                let (start, end) = range(range_part)?;
                Action::RangeStep { start, end }
            }
            (Some(ActionKind::Continue | ActionKind::Step | ActionKind::Stop) | None, _) => {
                return Err(Malformed("vCont action"));
            }
        };
        Ok(Self { action, thread })
    }

    /// Appends the action and `:thread` if it names threads.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(self.action.kind().letter());
        match self.action {
            Action::ContinueSignal(signal) | Action::StepSignal(signal) => {
                hex::write_byte(out, signal);
            }
            Action::RangeStep { start, end } => write_range(out, start, end),
            Action::Continue | Action::Step | Action::Stop => {}
        }
        if let Some(thread) = self.thread {
            out.push(b':');
            thread.write(out);
        }
    }
}

impl<'a> XferRead<'a> {
    /// `object:read:annex:offset,length`, after `qXfer:`; `None` for an
    /// operation other than `read`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a field is missing or does not read.
    pub fn parse(bytes: &'a [u8]) -> Result<Option<Self>, Malformed> {
        let (object, rest) = split_once(bytes, b':').ok_or(Malformed("qXfer request"))?;
        let Some(rest) = rest.strip_prefix(b"read:") else {
            return Ok(None);
        };
        let (annex, window) = rsplit_once(rest, b':').ok_or(Malformed("qXfer request"))?;
        let (offset, length) = range(window)?;
        Ok(Some(Self {
            object: text(object, "qXfer object")?,
            annex: text(annex, "qXfer annex")?,
            offset,
            length,
        }))
    }

    /// Appends the whole request, `qXfer:` included.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"qXfer:");
        out.extend_from_slice(self.object.as_bytes());
        out.extend_from_slice(b":read:");
        out.extend_from_slice(self.annex.as_bytes());
        out.push(b':');
        write_range(out, self.offset, self.length);
    }
}

/// A `vFile` request: a file operation on the server's side. Paths are
/// bytes, as the protocol sends them; the reply is a
/// [`FileReply`](crate::reply::FileReply).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileRequest {
    /// `open`: a file, with the protocol's open flags and mode bits.
    Open {
        /// The path.
        path: Vec<u8>,
        /// The open flags (the protocol's values, not the host's).
        flags: u64,
        /// The mode bits of a file created.
        mode: u64,
    },
    /// `close`.
    Close {
        /// The file descriptor.
        fd: u64,
    },
    /// `pread`: up to `count` bytes from `offset`.
    Pread {
        /// The file descriptor.
        fd: u64,
        /// How many bytes, at most.
        count: u64,
        /// Where from.
        offset: u64,
    },
    /// `pwrite`: `data` at `offset`.
    Pwrite {
        /// The file descriptor.
        fd: u64,
        /// Where to.
        offset: u64,
        /// The bytes.
        data: Vec<u8>,
    },
    /// `fstat`: an open file's `struct stat`.
    Fstat {
        /// The file descriptor.
        fd: u64,
    },
    /// `stat`: a path's `struct stat`, links followed.
    Stat {
        /// The path.
        path: Vec<u8>,
    },
    /// `lstat`: a path's `struct stat`, links not followed.
    Lstat {
        /// The path.
        path: Vec<u8>,
    },
    /// `unlink`: delete a file.
    Unlink {
        /// The path.
        path: Vec<u8>,
    },
    /// `readlink`: a link's target.
    Readlink {
        /// The path.
        path: Vec<u8>,
    },
    /// `setfs`: whose file system later requests use (a process's, or
    /// the server's own for 0).
    Setfs {
        /// The process.
        pid: u64,
    },
}

impl FileRequest {
    /// The request's name as GDB's manual writes it: `vFile:open`,
    /// `vFile:pread`...
    pub fn name(&self) -> &'static str {
        match self {
            Self::Open { .. } => "vFile:open",
            Self::Close { .. } => "vFile:close",
            Self::Pread { .. } => "vFile:pread",
            Self::Pwrite { .. } => "vFile:pwrite",
            Self::Fstat { .. } => "vFile:fstat",
            Self::Stat { .. } => "vFile:stat",
            Self::Lstat { .. } => "vFile:lstat",
            Self::Unlink { .. } => "vFile:unlink",
            Self::Readlink { .. } => "vFile:readlink",
            Self::Setfs { .. } => "vFile:setfs",
        }
    }

    /// `operation:parameters`, after `vFile:`; `None` for an operation the
    /// crate does not know.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a parameter is missing or does not read.
    pub fn parse(bytes: &[u8]) -> Result<Option<Self>, Malformed> {
        fn pair(text: &[u8]) -> Result<(&[u8], &[u8]), Malformed> {
            split_once(text, b',').ok_or(Malformed("vFile request"))
        }
        let Some((operation, parameters)) = split_once(bytes, b':') else {
            return Ok(None);
        };
        let number = |text: &[u8]| hex::read_number(text);
        let path = |text: &[u8]| {
            let mut path = Vec::new();
            hex::read_bytes(&mut path, text).map(|()| path)
        };
        Ok(Some(match operation {
            b"open" => {
                let (name, rest) = pair(parameters)?;
                let (flags, mode) = pair(rest)?;
                Self::Open {
                    path: path(name)?,
                    flags: number(flags)?,
                    mode: number(mode)?,
                }
            }
            b"close" => Self::Close {
                fd: number(parameters)?,
            },
            b"pread" => {
                let (fd, rest) = pair(parameters)?;
                let (count, offset) = pair(rest)?;
                Self::Pread {
                    fd: number(fd)?,
                    count: number(count)?,
                    offset: number(offset)?,
                }
            }
            b"pwrite" => {
                let (fd, rest) = pair(parameters)?;
                let (offset, escaped) = pair(rest)?;
                let mut data = Vec::new();
                unescape(&mut data, escaped).map_err(|_| Malformed("vFile request"))?;
                Self::Pwrite {
                    fd: number(fd)?,
                    offset: number(offset)?,
                    data,
                }
            }
            b"fstat" => Self::Fstat {
                fd: number(parameters)?,
            },
            b"stat" => Self::Stat {
                path: path(parameters)?,
            },
            b"lstat" => Self::Lstat {
                path: path(parameters)?,
            },
            b"unlink" => Self::Unlink {
                path: path(parameters)?,
            },
            b"readlink" => Self::Readlink {
                path: path(parameters)?,
            },
            b"setfs" => Self::Setfs {
                pid: number(parameters)?,
            },
            _ => return Ok(None),
        }))
    }

    /// Appends the whole request, `vFile:` included.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"vFile:");
        match self {
            Self::Open { path, flags, mode } => {
                out.extend_from_slice(b"open:");
                hex::write_bytes(out, path);
                out.push(b',');
                write_range(out, *flags, *mode);
            }
            Self::Close { fd } => {
                out.extend_from_slice(b"close:");
                hex::write_number(out, *fd);
            }
            Self::Pread { fd, count, offset } => {
                out.extend_from_slice(b"pread:");
                hex::write_number(out, *fd);
                out.push(b',');
                write_range(out, *count, *offset);
            }
            Self::Pwrite { fd, offset, data } => {
                out.extend_from_slice(b"pwrite:");
                write_range(out, *fd, *offset);
                out.push(b',');
                escape(out, data);
            }
            Self::Fstat { fd } => {
                out.extend_from_slice(b"fstat:");
                hex::write_number(out, *fd);
            }
            Self::Stat { path } => write_hex(out, b"stat:", path),
            Self::Lstat { path } => write_hex(out, b"lstat:", path),
            Self::Unlink { path } => write_hex(out, b"unlink:", path),
            Self::Readlink { path } => write_hex(out, b"readlink:", path),
            Self::Setfs { pid } => {
                out.extend_from_slice(b"setfs:");
                hex::write_number(out, *pid);
            }
        }
    }
}

/// `name` and `bytes` in hexadecimal.
fn write_hex(out: &mut Vec<u8>, name: &[u8], bytes: &[u8]) {
    out.extend_from_slice(name);
    hex::write_bytes(out, bytes);
}

/// The flags of a `vFile` `open`: the protocol's own, whatever the host's
/// are. Read-only is none of the others ([`O_RDONLY`](open_flags::O_RDONLY)).
pub mod open_flags {
    /// Read only: no flag.
    pub const O_RDONLY: u64 = 0;
    /// Write only.
    pub const O_WRONLY: u64 = 0x1;
    /// Read and write.
    pub const O_RDWR: u64 = 0x2;
    /// Writes append.
    pub const O_APPEND: u64 = 0x8;
    /// Create the file if it does not exist.
    pub const O_CREAT: u64 = 0x200;
    /// Empty the file.
    pub const O_TRUNC: u64 = 0x400;
    /// With `O_CREAT`, fail if the file exists.
    pub const O_EXCL: u64 = 0x800;
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn written(request: &Request<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        request.write(&mut out);
        out
    }

    #[test]
    fn signal_lists_read_any_digits_and_refuse_what_is_not_one() {
        assert_eq!(
            Request::parse(b"QPassSignals:e;1e"),
            Ok(Request::PassSignals(alloc::vec![0xe, 0x1e]))
        );
        for body in [
            &b"QPassSignals:0e;"[..],
            b"QProgramSignals:100",
            b"QDisableRandomization:",
        ] {
            assert!(Request::parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn requests_read_as_gdb_writes_them_and_write_back() {
        for body in [
            &b"qSupported:multiprocess+;swbreak+;xmlRegisters=i386"[..],
            b"QStartNoAckMode",
            b"QPassSignals:0e;14;1e",
            b"QPassSignals:",
            b"QProgramSignals:0e",
            b"QDisableRandomization:1",
            b"QDisableRandomization:0",
            b"?",
            b"g",
            b"G00ff",
            b"p1f",
            b"P1f=efbeadde",
            b"m4015bc,2",
            b"M1000,2:dead",
            b"Z0,401000,1",
            b"z2,7ffe0000,8",
            b"Z1,401000,1;X3,220c",
            b"vCont?",
            b"vCont;s:p1.2;c",
            b"vCont;C0b:3;r1000,1010:2;t",
            b"c",
            b"c4010a0",
            b"s",
            b"C05",
            b"C1e;401000",
            b"S0b",
            b"S05;10",
            b"bc",
            b"bs",
            b"Hgp1.2",
            b"Hc-1",
            b"qfThreadInfo",
            b"qsThreadInfo",
            b"qC",
            b"T1",
            b"qXfer:features:read:target.xml:0,ffb",
            b"qXfer:libraries-svr4:read::0,1000",
            b"qRcmd,6c6d",
            b"qOffsets",
            b"qAttached",
            b"qAttached:5",
            b"D",
            b"D;1a",
            b"k",
            b"vMustReplyEmpty",
            b"x401000,200",
            b"X1000,3:a}]b",
            b"X1000,0:",
            b"vFile:setfs:0",
            b"vFile:open:2f6574632f706173737764,0,1a4",
            b"vFile:pread:5,1000,0",
            b"vFile:pwrite:5,10,a,b}]",
            b"vFile:close:5",
            b"vFile:readlink:2f70726f632f312f657865",
            b"!",
            b"vAttach;4d2",
            b"vKill;4d2",
            b"qGetTIBAddr:p1.2",
            b"qThreadStopInfo2",
            b"qWatchpointSupportInfo:",
            b"qHostInfo",
            b"qProcessInfo",
            b"qMemoryRegionInfo:fffff80000001000",
        ] {
            let request = Request::parse(body).unwrap();
            assert!(!matches!(request, Request::Unknown(_)), "{body:?}");
            assert_eq!(written(&request), body);
        }
    }

    #[test]
    fn fields_read_as_their_types() {
        assert_eq!(
            Request::parse(b"M1000,2:dead"),
            Ok(Request::WriteMemory {
                address: 0x1000,
                data: [0xde, 0xad].to_vec()
            })
        );
        assert_eq!(
            Request::parse(b"qXfer:object:read:a:b:10,20"),
            Ok(Request::XferRead(XferRead {
                object: "object",
                annex: "a:b",
                offset: 0x10,
                length: 0x20
            }))
        );
        assert_eq!(
            Request::parse(b"qRcmd,6c6d"),
            Ok(Request::Monitor(b"lm".to_vec()))
        );
        // LLDB's `x` writes `0x`; GDB's `X` escapes its data.
        assert_eq!(
            Request::parse(b"x0x1000,0x200"),
            Ok(Request::ReadMemoryBinary {
                address: 0x1000,
                length: 0x200
            })
        );
        assert_eq!(
            Request::parse(b"X1000,3:a}]b"),
            Ok(Request::WriteMemoryBinary {
                address: 0x1000,
                data: b"a}b".to_vec()
            })
        );
        assert_eq!(
            Request::parse(b"vFile:pwrite:5,10,a,b}]"),
            Ok(Request::File(FileRequest::Pwrite {
                fd: 5,
                offset: 0x10,
                data: b"a,b}".to_vec()
            }))
        );
        assert_eq!(
            Request::parse(b"vFile:open:2f,0,1a4"),
            Ok(Request::File(FileRequest::Open {
                path: b"/".to_vec(),
                flags: 0,
                mode: 0o644
            }))
        );
        let Ok(Request::Resume(actions)) = Request::parse(b"vCont;r1000,1010:2;c") else {
            panic!("vCont");
        };
        assert_eq!(
            actions.first().map(|action| action.action),
            Some(Action::RangeStep {
                start: 0x1000,
                end: 0x1010
            })
        );
        assert_eq!(actions.get(1).map(|action| action.thread), Some(None));
    }

    #[test]
    fn resumes_with_a_signal_read_its_two_digits_and_the_address() {
        assert_eq!(
            Request::parse(b"C1E;401000"),
            Ok(Request::ContinueSignal {
                signal: 0x1e,
                address: Some(0x40_1000)
            })
        );
        assert_eq!(
            Request::parse(b"S0b"),
            Ok(Request::StepSignal {
                signal: 0xb,
                address: None
            })
        );
        assert_eq!(Request::parse(b"bc"), Ok(Request::ReverseContinue));
        assert_eq!(Request::parse(b"bs"), Ok(Request::ReverseStep));
        let signalled = Request::StepSignal {
            signal: 2,
            address: Some(0),
        };
        assert_eq!(written(&signalled), b"S02;0");
        assert_eq!(Request::parse(&written(&signalled)), Ok(signalled));
    }

    #[test]
    fn every_request_expects_the_reply_the_manual_gives() {
        let groups: [(Expect, &[&[u8]]); 4] = [
            (
                Expect::Ok,
                &[
                    b"QStartNoAckMode",
                    b"QPassSignals:0e",
                    b"QProgramSignals:",
                    b"QDisableRandomization:1",
                    b"G00ff",
                    b"P1f=efbeadde",
                    b"M1000,2:dead",
                    b"X1000,0:",
                    b"Z0,401000,1",
                    b"z2,7ffe0000,8",
                    b"Hgp1.2",
                    b"T1",
                    b"qRcmd,6c6d",
                    b"D",
                    b"D;1a",
                    b"!",
                    b"vKill;4d2",
                ],
            ),
            (
                Expect::Data,
                &[
                    b"qSupported:swbreak+",
                    b"g",
                    b"p1f",
                    b"m4015bc,2",
                    b"x401000,200",
                    b"vCont?",
                    b"qfThreadInfo",
                    b"qsThreadInfo",
                    b"qC",
                    b"qXfer:features:read:target.xml:0,ffb",
                    b"qOffsets",
                    b"qAttached:5",
                    b"qGetTIBAddr:p1.2",
                    b"vFile:close:5",
                    b"qHostInfo",
                    b"qProcessInfo",
                    b"qMemoryRegionInfo:1000",
                    b"qWatchpointSupportInfo:",
                    b"qTStatus",
                ],
            ),
            (
                Expect::Stop,
                &[
                    b"?",
                    b"c",
                    b"s4010a0",
                    b"C05",
                    b"S05;10",
                    b"bc",
                    b"bs",
                    b"vCont;s:p1.2;c",
                    b"vAttach;4d2",
                    b"vRun;2f62696e2f7368",
                    b"qThreadStopInfo2",
                ],
            ),
            (Expect::Nothing, &[b"k", b"vMustReplyEmpty"]),
        ];
        for (expect, bodies) in groups {
            for body in bodies {
                assert_eq!(Request::parse(body).unwrap().expects(), expect, "{body:?}");
            }
        }
    }

    #[test]
    fn requests_are_named_as_the_manual_names_them() {
        for (body, name) in [
            (&b"vCont?"[..], "vCont?"),
            (b"vCont;c", "vCont"),
            (b"Hc-1", "Hc"),
            (b"Hg0", "Hg"),
            (b"QPassSignals:0e", "QPassSignals"),
            (b"Z1,401000,1", "Z1"),
            (b"z4,1000,8", "z4"),
            (b"C05", "C"),
            (b"bs", "bs"),
            (b"vFile:pread:5,1000,0", "vFile:pread"),
            (b"qXfer:features:read:target.xml:0,ffb", "qXfer"),
        ] {
            let request = Request::parse(body).unwrap();
            assert_eq!(request.name(), name, "{body:?}");
            assert_eq!(request.unknown_name(), None, "{body:?}");
        }
        for (body, name) in [
            (&b"vRun;2f62696e2f7368"[..], "vRun"),
            (b"QNonStop:1", "QNonStop"),
            (b"qTStatus", "qTStatus"),
            (b"q\xffx:1", "q"),
        ] {
            let request = Request::parse(body).unwrap();
            assert_eq!(request.name(), "unknown", "{body:?}");
            assert_eq!(request.unknown_name(), Some(name), "{body:?}");
        }
    }

    #[test]
    fn an_action_without_its_signal_keeps_its_kind_of_motion() {
        for (action, plain) in [
            (Action::ContinueSignal(2), Action::Continue),
            (Action::StepSignal(5), Action::Step),
            (Action::Stop, Action::Stop),
            (
                Action::RangeStep { start: 1, end: 2 },
                Action::RangeStep { start: 1, end: 2 },
            ),
        ] {
            assert_eq!(action.without_signal(), plain);
        }
    }

    #[test]
    fn only_x_leaves_console_output_to_its_reply() {
        for body in [&b"x0,0"[..], b"x0x1000,0x200"] {
            assert!(!Request::parse(body).unwrap().takes_output(), "{body:?}");
        }
        for body in [&b"m0,1"[..], b"qRcmd,6c6d", b"c", b"qTStatus"] {
            assert!(Request::parse(body).unwrap().takes_output(), "{body:?}");
        }
    }

    #[test]
    fn known_requests_with_bad_fields_are_malformed() {
        for body in [
            &b"m10"[..],
            b"M1000,3:dead",
            b"Z5,1,1",
            b"Z0,1",
            b"vCont;q",
            b"vCont;",
            b"vCont;c1",
            b"Hx1",
            b"qXfer:features:read:target.xml:0",
            b"D1",
            b"pzz",
            b"qRcmd,6",
            b"qSupported:swbreak",
            b"X1000,4:a}]b",
            b"X1000,1:}",
            b"x1000",
            b"vFile:open:2f,0",
            b"vFile:pread:5,1000",
            b"vFile:stat:2",
            b"vAttach;",
            b"vAttach;pid",
            b"vKill;",
            b"qGetTIBAddr:x",
            b"qThreadStopInfo",
            b"qThreadStopInfop1.2",
            b"qMemoryRegionInfo:",
            b"C",
            b"C5",
            b"C123",
            b"Czz",
            b"C05;",
            b"C05;zz",
            b"S",
            b"S5;10",
            b"S05;1;2",
        ] {
            assert!(Request::parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn unknown_requests_keep_their_body() {
        for body in [
            &b"qTStatus"[..],
            b"vFile:fsync:5",
            b"vFile",
            b"qXfer:features:write:target.xml:0:",
            b"vCont",
            b"qRcmd",
            b"!!",
            b"vAttach",
            b"qMemoryRegionInfo",
            b"b",
            b"bcc",
        ] {
            assert_eq!(Request::parse(body), Ok(Request::Unknown(body)));
        }
    }
}
