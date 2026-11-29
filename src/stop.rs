//! Stop replies: why the target stopped (`S`, `T`), that a process exited
//! (`W`) or was terminated by a signal (`X`), that a thread exited (`w`),
//! that no thread is left to resume (`N`); and console output (`O`), which
//! a server sends while the target runs and during `qRcmd`.

use alloc::vec::Vec;

use crate::thread::{Id, ThreadId};
use crate::{Malformed, hex, split_once, text};

/// A stop reply, or console output.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopReply<'a> {
    /// `S` or `T`: a signal stopped the target.
    Signal(Signalled<'a>),
    /// `W`: a process exited.
    Exited {
        /// Its exit status.
        status: u8,
        /// Which process, with `multiprocess`.
        process: Option<Id>,
    },
    /// `X`: a signal terminated a process.
    Terminated {
        /// The signal.
        signal: u8,
        /// Which process, with `multiprocess`.
        process: Option<Id>,
    },
    /// `w`: a thread exited.
    ThreadExited {
        /// Its exit status.
        status: u8,
        /// The thread.
        thread: ThreadId,
    },
    /// `N`: no thread is left to resume.
    NoResumed,
    /// `O`: console output, decoded.
    Output(Vec<u8>),
}

/// Why a signal stopped the target, as `T` gives it (`S` gives only the
/// signal).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signalled<'a> {
    /// The signal (5, `SIGTRAP`, for breakpoints and steps).
    pub signal: u8,
    /// The thread that stopped.
    pub thread: Option<ThreadId>,
    /// The core it ran on.
    pub core: Option<u64>,
    /// What stopped it, when the server says.
    pub reason: Option<Reason<'a>>,
    /// Registers' values, by number, as the server gave them.
    pub registers: Vec<(u64, Vec<Option<u8>>)>,
    /// Fields the crate does not know, name and value as sent.
    pub other: Vec<(&'a str, &'a str)>,
}

/// What stopped a thread.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason<'a> {
    /// `watch`: a write watchpoint, at the address written.
    Watch(u64),
    /// `rwatch`: a read watchpoint.
    ReadWatch(u64),
    /// `awatch`: an access watchpoint.
    AccessWatch(u64),
    /// `swbreak`: a software breakpoint.
    SoftwareBreak,
    /// `hwbreak`: a hardware breakpoint.
    HardwareBreak,
    /// `library`: the loaded libraries changed.
    Library,
    /// `replaylog`: replay reached the log's `begin` or `end`.
    ReplayLog(&'a str),
    /// `exec`: the process ran a new program, at this path.
    Exec(Vec<u8>),
    /// `fork`: the thread forked this new one.
    Fork(ThreadId),
    /// `vfork`.
    VFork(ThreadId),
    /// `vforkdone`.
    VForkDone,
    /// `clone`: the thread cloned this new one.
    Clone(ThreadId),
    /// `create`: a thread was created.
    Create,
    /// `syscall_entry`: entering this system call.
    SyscallEntry(u64),
    /// `syscall_return`: returning from this system call.
    SyscallReturn(u64),
}

impl<'a> StopReply<'a> {
    /// A stop reply or console output.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it is neither, or a field does not read. `OK` is
    /// not output.
    pub fn parse(body: &'a [u8]) -> Result<Self, Malformed> {
        let (&letter, rest) = body.split_first().ok_or(Malformed("stop reply"))?;
        match letter {
            b'S' => Ok(Self::Signal(Signalled {
                signal: hex::read_byte(rest)?,
                ..Signalled::default()
            })),
            b'T' => Signalled::parse(rest).map(Self::Signal),
            b'W' | b'X' => {
                let (status, process) = match split_once(rest, b';') {
                    Some((status, field)) => {
                        let process = field
                            .strip_prefix(b"process:")
                            .ok_or(Malformed("stop reply"))?;
                        (status, Some(Id::parse(process)?))
                    }
                    None => (rest, None),
                };
                let status = hex::read_small(status)?;
                Ok(if letter == b'W' {
                    Self::Exited { status, process }
                } else {
                    Self::Terminated {
                        signal: status,
                        process,
                    }
                })
            }
            b'w' => {
                let (status, thread) = split_once(rest, b';').ok_or(Malformed("stop reply"))?;
                Ok(Self::ThreadExited {
                    status: hex::read_small(status)?,
                    thread: ThreadId::parse(thread)?,
                })
            }
            b'N' if rest.is_empty() => Ok(Self::NoResumed),
            b'O' if rest != b"K" => {
                let mut output = Vec::new();
                hex::read_bytes(&mut output, rest)?;
                Ok(Self::Output(output))
            }
            _ => Err(Malformed("stop reply")),
        }
    }

    /// Whether it is a stop reply, not console output.
    pub fn is_stop(&self) -> bool {
        !matches!(self, Self::Output(_))
    }

    /// Whether it says a process ended: it exited (`W`) or a signal
    /// terminated it (`X`).
    pub fn is_end(&self) -> bool {
        matches!(self, Self::Exited { .. } | Self::Terminated { .. })
    }

    /// The thread a signal stopped, when the reply names it (`T` with
    /// `thread`). A thread that exited (`w`) is not one.
    pub fn thread(&self) -> Option<ThreadId> {
        match self {
            Self::Signal(signalled) => signalled.thread,
            Self::Exited { .. }
            | Self::Terminated { .. }
            | Self::ThreadExited { .. }
            | Self::NoResumed
            | Self::Output(_) => None,
        }
    }

    /// Appends the reply: `S` for a signal with nothing more to say, else
    /// `T`.
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Signal(signalled) => signalled.write(out),
            Self::Exited { status, process } => write_exit(out, b'W', *status, *process),
            Self::Terminated { signal, process } => write_exit(out, b'X', *signal, *process),
            Self::ThreadExited { status, thread } => {
                out.push(b'w');
                hex::write_byte(out, *status);
                out.push(b';');
                thread.write(out);
            }
            Self::NoResumed => out.push(b'N'),
            Self::Output(output) => {
                out.push(b'O');
                hex::write_bytes(out, output);
            }
        }
    }
}

fn write_exit(out: &mut Vec<u8>, letter: u8, status: u8, process: Option<Id>) {
    out.push(letter);
    hex::write_byte(out, status);
    if let Some(process) = process {
        out.extend_from_slice(b";process:");
        process.write(out);
    }
}

impl<'a> Signalled<'a> {
    /// The signal and `name:value;` fields after `T`.
    fn parse(rest: &'a [u8]) -> Result<Self, Malformed> {
        let (signal, fields) = rest.split_at_checked(2).ok_or(Malformed("stop reply"))?;
        let mut signalled = Self {
            signal: hex::read_byte(signal)?,
            ..Self::default()
        };
        for field in fields.split(|&byte| byte == b';') {
            if field.is_empty() {
                continue;
            }
            let (name, value) = split_once(field, b':').ok_or(Malformed("stop reply field"))?;
            signalled.field(text(name, "stop reply field")?, value)?;
        }
        Ok(signalled)
    }

    /// Takes the field `name:value`.
    fn field(&mut self, name: &'a str, value: &'a [u8]) -> Result<(), Malformed> {
        let reason = match name {
            "thread" => {
                self.thread = Some(ThreadId::parse(value)?);
                return Ok(());
            }
            "core" => {
                self.core = Some(hex::read_number(value)?);
                return Ok(());
            }
            "watch" => Reason::Watch(hex::read_number(value)?),
            "rwatch" => Reason::ReadWatch(hex::read_number(value)?),
            "awatch" => Reason::AccessWatch(hex::read_number(value)?),
            "swbreak" => Reason::SoftwareBreak,
            "hwbreak" => Reason::HardwareBreak,
            "library" => Reason::Library,
            "replaylog" => Reason::ReplayLog(text(value, "stop reply field")?),
            "exec" => {
                let mut path = Vec::new();
                hex::read_bytes(&mut path, value)?;
                Reason::Exec(path)
            }
            "fork" => Reason::Fork(ThreadId::parse(value)?),
            "vfork" => Reason::VFork(ThreadId::parse(value)?),
            "vforkdone" => Reason::VForkDone,
            "clone" => Reason::Clone(ThreadId::parse(value)?),
            "create" => Reason::Create,
            "syscall_entry" => Reason::SyscallEntry(hex::read_number(value)?),
            "syscall_return" => Reason::SyscallReturn(hex::read_number(value)?),
            _ => {
                if let Ok(number) = hex::read_number(name.as_bytes()) {
                    let mut register = Vec::new();
                    hex::read_register(&mut register, value)?;
                    self.registers.push((number, register));
                } else {
                    self.other.push((name, text(value, "stop reply field")?));
                }
                return Ok(());
            }
        };
        self.reason = Some(reason);
        Ok(())
    }

    /// Appends `S` and the signal, or `T`, the signal and the fields.
    fn write(&self, out: &mut Vec<u8>) {
        let plain = self.thread.is_none()
            && self.core.is_none()
            && self.reason.is_none()
            && self.registers.is_empty()
            && self.other.is_empty();
        out.push(if plain { b'S' } else { b'T' });
        hex::write_byte(out, self.signal);
        if let Some(thread) = self.thread {
            out.extend_from_slice(b"thread:");
            thread.write(out);
            out.push(b';');
        }
        if let Some(core) = self.core {
            out.extend_from_slice(b"core:");
            hex::write_number(out, core);
            out.push(b';');
        }
        if let Some(reason) = &self.reason {
            reason.write(out);
            out.push(b';');
        }
        for (number, value) in &self.registers {
            hex::write_number(out, *number);
            out.push(b':');
            hex::write_register(out, value);
            out.push(b';');
        }
        for (name, value) in &self.other {
            out.extend_from_slice(name.as_bytes());
            out.push(b':');
            out.extend_from_slice(value.as_bytes());
            out.push(b';');
        }
    }
}

impl Reason<'_> {
    /// The address a watchpoint (`watch`, `rwatch`, `awatch`) gives.
    pub fn watch_address(&self) -> Option<u64> {
        match self {
            Self::Watch(address) | Self::ReadWatch(address) | Self::AccessWatch(address) => {
                Some(*address)
            }
            Self::SoftwareBreak
            | Self::HardwareBreak
            | Self::Library
            | Self::ReplayLog(_)
            | Self::Exec(_)
            | Self::Fork(_)
            | Self::VFork(_)
            | Self::VForkDone
            | Self::Clone(_)
            | Self::Create
            | Self::SyscallEntry(_)
            | Self::SyscallReturn(_) => None,
        }
    }

    /// Whether a breakpoint stop was at a hardware breakpoint: `Some(false)`
    /// for `swbreak`, `Some(true)` for `hwbreak`, `None` for a reason that
    /// is not a breakpoint.
    pub fn breakpoint_in_hardware(&self) -> Option<bool> {
        match self {
            Self::SoftwareBreak => Some(false),
            Self::HardwareBreak => Some(true),
            Self::Watch(_)
            | Self::ReadWatch(_)
            | Self::AccessWatch(_)
            | Self::Library
            | Self::ReplayLog(_)
            | Self::Exec(_)
            | Self::Fork(_)
            | Self::VFork(_)
            | Self::VForkDone
            | Self::Clone(_)
            | Self::Create
            | Self::SyscallEntry(_)
            | Self::SyscallReturn(_) => None,
        }
    }

    /// Appends `name:value`.
    fn write(&self, out: &mut Vec<u8>) {
        let name: &[u8] = match self {
            Self::Watch(_) => b"watch:",
            Self::ReadWatch(_) => b"rwatch:",
            Self::AccessWatch(_) => b"awatch:",
            Self::SoftwareBreak => b"swbreak:",
            Self::HardwareBreak => b"hwbreak:",
            Self::Library => b"library:",
            Self::ReplayLog(_) => b"replaylog:",
            Self::Exec(_) => b"exec:",
            Self::Fork(_) => b"fork:",
            Self::VFork(_) => b"vfork:",
            Self::VForkDone => b"vforkdone:",
            Self::Clone(_) => b"clone:",
            Self::Create => b"create:",
            Self::SyscallEntry(_) => b"syscall_entry:",
            Self::SyscallReturn(_) => b"syscall_return:",
        };
        out.extend_from_slice(name);
        match self {
            Self::Watch(number)
            | Self::ReadWatch(number)
            | Self::AccessWatch(number)
            | Self::SyscallEntry(number)
            | Self::SyscallReturn(number) => hex::write_number(out, *number),
            Self::ReplayLog(end) => out.extend_from_slice(end.as_bytes()),
            Self::Exec(path) => hex::write_bytes(out, path),
            Self::Fork(thread) | Self::VFork(thread) | Self::Clone(thread) => thread.write(out),
            Self::SoftwareBreak
            | Self::HardwareBreak
            | Self::Library
            | Self::VForkDone
            | Self::Create => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::num::NonZeroU64;

    use super::*;

    fn written(reply: &StopReply<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        reply.write(&mut out);
        out
    }

    #[test]
    fn a_breakpoint_stop_reads_its_thread_reason_and_registers() {
        let body = b"T05thread:p1.2;core:3;swbreak:;10:0010400000000000;6:xxxx;extra:v;";
        let StopReply::Signal(signalled) = StopReply::parse(body).unwrap() else {
            panic!("a signal");
        };
        assert_eq!(signalled.signal, 5);
        assert_eq!(
            signalled.thread,
            Some(ThreadId {
                process: Some(Id::Is(NonZeroU64::new(1).unwrap())),
                thread: Id::Is(NonZeroU64::new(2).unwrap()),
            })
        );
        assert_eq!(signalled.core, Some(3));
        assert_eq!(signalled.reason, Some(Reason::SoftwareBreak));
        assert_eq!(
            signalled.registers,
            [
                (
                    0x10,
                    vec![
                        Some(0),
                        Some(0x10),
                        Some(0x40),
                        Some(0),
                        Some(0),
                        Some(0),
                        Some(0),
                        Some(0)
                    ]
                ),
                (6, vec![None, None]),
            ]
        );
        assert_eq!(signalled.other, [("extra", "v")]);
        let reply = StopReply::Signal(signalled);
        assert_eq!(StopReply::parse(&written(&reply)), Ok(reply));
    }

    #[test]
    fn a_plain_signal_is_written_as_s() {
        let reply = StopReply::parse(b"T02").unwrap();
        assert_eq!(written(&reply), b"S02");
        assert_eq!(StopReply::parse(b"S02"), Ok(reply));
    }

    #[test]
    fn exits_and_output_read_and_write_back() {
        for body in [
            &b"W00"[..],
            b"W01;process:a",
            b"X09",
            b"w00;p1.2",
            b"N",
            b"O48690a",
        ] {
            let reply = StopReply::parse(body).unwrap();
            assert_eq!(written(&reply), body);
        }
        assert_eq!(
            StopReply::parse(b"O48690a"),
            Ok(StopReply::Output(b"Hi\n".to_vec()))
        );
    }

    #[test]
    fn an_exit_status_without_a_leading_zero_reads_as_gdbserver_writes_it() {
        // gdbserver 17.2 with `multiprocess+`.
        let process = Some(Id::parse(b"19f2b6").unwrap());
        assert_eq!(
            StopReply::parse(b"W7;process:19f2b6"),
            Ok(StopReply::Exited { status: 7, process })
        );
        assert_eq!(
            StopReply::parse(b"Xe;process:19f2b6"),
            Ok(StopReply::Terminated {
                signal: 0xe,
                process
            })
        );
        assert_eq!(
            StopReply::parse(b"w1;p1.2").map(|reply| written(&reply)),
            Ok(b"w01;p1.2".to_vec())
        );
        for body in [&b"W100"[..], b"X", b"W7;process:"] {
            assert!(StopReply::parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn ok_and_malformed_fields_are_not_stop_replies() {
        for body in [
            &b"OK"[..],
            b"",
            b"T5",
            b"T05thread",
            b"T05watch:zz",
            b"W00;pid:1",
            b"S5",
        ] {
            assert!(StopReply::parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn helpers_tell_stops_ends_threads_and_watched_addresses() {
        let kinds = |body: &[u8]| {
            let reply = StopReply::parse(body).unwrap();
            (reply.is_stop(), reply.is_end(), reply.thread())
        };
        let thread = ThreadId::parse(b"p1.2").ok();
        assert_eq!(kinds(b"T05thread:p1.2;"), (true, false, thread));
        assert_eq!(kinds(b"S05"), (true, false, None));
        assert_eq!(kinds(b"W00"), (true, true, None));
        assert_eq!(kinds(b"X09;process:a"), (true, true, None));
        assert_eq!(kinds(b"w00;p1.2"), (true, false, None));
        assert_eq!(kinds(b"N"), (true, false, None));
        assert_eq!(kinds(b"O48"), (false, false, None));

        let reason = |body: &'static [u8]| {
            let Ok(StopReply::Signal(signalled)) = StopReply::parse(body) else {
                panic!("a signal");
            };
            signalled.reason
        };
        for body in [
            &b"T05watch:1000;"[..],
            b"T05rwatch:1000;",
            b"T05awatch:1000;",
        ] {
            let watch = reason(body).unwrap();
            assert_eq!(watch.watch_address(), Some(0x1000));
            assert_eq!(watch.breakpoint_in_hardware(), None);
        }
        let software = reason(b"T05swbreak:;").unwrap();
        assert_eq!(software.watch_address(), None);
        assert_eq!(software.breakpoint_in_hardware(), Some(false));
        assert_eq!(
            reason(b"T05hwbreak:;").unwrap().breakpoint_in_hardware(),
            Some(true)
        );
        assert_eq!(
            reason(b"T05syscall_entry:1000;").unwrap().watch_address(),
            None
        );
    }
}
