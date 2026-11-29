//! Process and thread ids: a positive number, `-1` for all, `0` for any;
//! with the `multiprocess` feature, `p<pid>.<tid>` (`p<pid>` alone being
//! all of its threads).

use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::{Malformed, hex, split_once};

/// A process or a thread, or all of them, or any one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    /// `-1`: all.
    All,
    /// `0`: any one, the server's choice.
    Any,
    /// A positive number.
    Is(NonZeroU64),
}

impl Id {
    /// `text` as an id.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it is neither `-1` nor a hexadecimal number.
    pub fn parse(text: &[u8]) -> Result<Self, Malformed> {
        if text == b"-1" {
            return Ok(Self::All);
        }
        let number = hex::read_number(text).map_err(|_| Malformed("thread id"))?;
        Ok(NonZeroU64::new(number).map_or(Self::Any, Self::Is))
    }

    /// Appends the id.
    pub fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::All => out.extend_from_slice(b"-1"),
            Self::Any => out.push(b'0'),
            Self::Is(number) => hex::write_number(out, number.get()),
        }
    }

    /// The number it is, if it names one process or thread; `None` for
    /// all (`-1`) and any (`0`).
    pub fn number(self) -> Option<u64> {
        match self {
            Self::Is(number) => Some(number.get()),
            Self::All | Self::Any => None,
        }
    }
}

/// A thread: in a process (`p<pid>.<tid>`), or on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ThreadId {
    /// The process, when the id names one.
    pub process: Option<Id>,
    /// The thread.
    pub thread: Id,
}

impl ThreadId {
    /// A thread named without its process.
    pub fn thread(thread: Id) -> Self {
        Self {
            process: None,
            thread,
        }
    }

    /// `text` as a thread id. `p<pid>` alone is all of the process's
    /// threads.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a part is not an id.
    pub fn parse(text: &[u8]) -> Result<Self, Malformed> {
        let Some(rest) = text.strip_prefix(b"p") else {
            return Ok(Self::thread(Id::parse(text)?));
        };
        let (process, thread) = match split_once(rest, b'.') {
            Some((process, thread)) => (Id::parse(process)?, Id::parse(thread)?),
            None => (Id::parse(rest)?, Id::All),
        };
        Ok(Self {
            process: Some(process),
            thread,
        })
    }

    /// Appends the thread id.
    pub fn write(&self, out: &mut Vec<u8>) {
        if let Some(process) = self.process {
            out.push(b'p');
            process.write(out);
            out.push(b'.');
        }
        self.thread.write(out);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn is(number: u64) -> Id {
        Id::Is(NonZeroU64::new(number).unwrap())
    }

    #[test]
    fn thread_ids_read_every_form_and_write_one() {
        for (text, id, written) in [
            (&b"-1"[..], ThreadId::thread(Id::All), &b"-1"[..]),
            (b"0", ThreadId::thread(Id::Any), b"0"),
            (b"1a", ThreadId::thread(is(0x1a)), b"1a"),
            (
                b"p1.2",
                ThreadId {
                    process: Some(is(1)),
                    thread: is(2),
                },
                b"p1.2",
            ),
            (
                b"p1",
                ThreadId {
                    process: Some(is(1)),
                    thread: Id::All,
                },
                b"p1.-1",
            ),
            (
                b"p-1.-1",
                ThreadId {
                    process: Some(Id::All),
                    thread: Id::All,
                },
                b"p-1.-1",
            ),
        ] {
            assert_eq!(ThreadId::parse(text), Ok(id), "{text:?}");
            let mut out = Vec::new();
            id.write(&mut out);
            assert_eq!(out, written);
        }
        assert!(ThreadId::parse(b"p").is_err());
        assert!(ThreadId::parse(b"-2").is_err());
        assert!(ThreadId::parse(b"p1.").is_err());
    }

    #[test]
    fn only_a_positive_id_has_a_number() {
        assert_eq!(is(0x1a).number(), Some(0x1a));
        assert_eq!(Id::All.number(), None);
        assert_eq!(Id::Any.number(), None);
    }
}
