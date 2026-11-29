//! The documents a `qXfer` read returns besides target descriptions
//! ([`crate::target`]): the thread list (`threads`), the loaded libraries
//! (`libraries`, and `libraries-svr4` as Linux and the BSDs list them),
//! the memory map (`memory-map`), data about the operating system such as
//! its processes (`osdata`), and the auxiliary vector (`auxv`, binary).
//! Each reads as GDB reads it and is written as gdbserver writes it; a
//! server answers each read with
//! [`XferChunk::window`](crate::reply::XferChunk::window) over the written
//! document.
//!
//! A client reads any object, these and target descriptions alike, window
//! by window with a [`Reader`], each window as large as [`window_for`] the
//! server's packet size allows.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;

use crate::Request;
use crate::reply::{Expect, Unexpected, XferChunk};
use crate::request::XferRead;
use crate::thread::ThreadId;
use crate::xml::{Element, escape, number};
use crate::{Malformed, hex};

const DECLARATION: &str = "<?xml version=\"1.0\"?>\n";

/// The window a client asks a `qXfer` read for so that the reply fits in
/// `packet_size` bytes, a server's `PacketSize`: the reply is `m` or `l`
/// and at most that many bytes of data once escaped, as a server counts
/// them ([`XferChunk::window`]), so `packet_size - 1`, and at least 1.
pub fn window_for(packet_size: usize) -> u64 {
    u64::try_from(packet_size.saturating_sub(1).max(1)).unwrap_or(u64::MAX)
}

/// A `qXfer` object read window by window: each request asks for the next
/// window at the offset read so far, and each reply's data is appended
/// until the server says the object ended (`l`). A server that sends more
/// than the caller allows, or a window of nothing that says more follows,
/// is stopped.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    object: &'a str,
    annex: &'a str,
    window: u64,
    total_limit: usize,
    data: Vec<u8>,
    done: bool,
}

impl<'a> Reader<'a> {
    /// A read of `object`'s `annex` (`features` and `target.xml`; the
    /// annex is empty for most objects), `window` bytes a request
    /// ([`window_for`]), and at most `total_limit` bytes in all.
    pub fn new(object: &'a str, annex: &'a str, window: u64, total_limit: usize) -> Self {
        Self {
            object,
            annex,
            window,
            total_limit,
            data: Vec::new(),
            done: false,
        }
    }

    /// The request for the next window; `None` once the object ended.
    pub fn next(&self) -> Option<Request<'a>> {
        (!self.done).then(|| {
            Request::XferRead(XferRead {
                object: self.object,
                annex: self.annex,
                offset: u64::try_from(self.data.len()).unwrap_or(u64::MAX),
                length: self.window,
            })
        })
    }

    /// Takes the reply to the request [`Self::next`] gave; whether the
    /// object ended. A reply after the end changes nothing. An error ends
    /// the read.
    ///
    /// # Errors
    ///
    /// [`XferError::Unexpected`] for a status: an error, `OK`, or the
    /// empty reply (the server does not know the object or the annex);
    /// [`XferError::Malformed`] if the window does not read;
    /// [`XferError::TooLong`] with `total_limit` if the object is longer;
    /// [`XferError::NoProgress`] for a window of nothing before the end.
    pub fn feed<'r>(&mut self, reply: &'r [u8]) -> Result<bool, XferError<'r>> {
        if self.done {
            return Ok(true);
        }
        let body = Expect::Data.check(reply).map_err(XferError::Unexpected)?;
        let before = self.data.len();
        let more = XferChunk::parse_into(body, &mut self.data).map_err(XferError::Malformed)?;
        if self.data.len() > self.total_limit {
            self.data.truncate(before);
            return Err(XferError::TooLong {
                limit: self.total_limit,
            });
        }
        if !more {
            self.done = true;
            return Ok(true);
        }
        if self.data.len() == before {
            return Err(XferError::NoProgress);
        }
        Ok(false)
    }

    /// The object's bytes read: all of it once [`Self::feed`] said it
    /// ended, and never more than `total_limit` bytes.
    pub fn finish(self) -> Vec<u8> {
        self.data
    }
}

/// Why a `qXfer` read ([`Reader`]) or a thread listing
/// ([`ThreadLister`](crate::reply::ThreadLister)) stopped.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XferError<'a> {
    /// The reply is a status, not a part: an error, `OK`, or the empty
    /// reply.
    Unexpected(Unexpected<'a>),
    /// The part does not read.
    Malformed(Malformed),
    /// Past the caller's limit: `limit` bytes of an object, or `limit`
    /// parts of a thread list.
    TooLong {
        /// The limit.
        limit: usize,
    },
    /// A window of nothing that says more follows: the read would never
    /// end.
    NoProgress,
}

impl fmt::Display for XferError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unexpected(unexpected) => write!(f, "{unexpected}"),
            Self::Malformed(malformed) => write!(f, "{malformed}"),
            Self::TooLong { limit } => write!(f, "past the limit of {limit}"),
            Self::NoProgress => f.write_str("a window of nothing before the end"),
        }
    }
}

impl core::error::Error for XferError<'_> {}

/// The thread list (`qXfer:threads:read`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Threads {
    /// The threads, in order.
    pub threads: Vec<Thread>,
}

/// A thread in the thread list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thread {
    /// Its id.
    pub id: ThreadId,
    /// The processor core it last ran on, if given.
    pub core: Option<u64>,
    /// Its name, if given.
    pub name: Option<String>,
    /// The handle the target knows it by, if given.
    pub handle: Option<Vec<u8>>,
    /// What more to show of it (the element's text, trimmed), if any.
    pub extra: Option<String>,
}

impl Threads {
    /// A `<threads>` document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is not
    /// `<threads>`, or a thread's id, core or handle does not read.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = root(xml, "threads")?;
        let threads = root
            .children("thread")
            .map(|thread| {
                let handle = thread
                    .attribute("handle")
                    .map(|text| {
                        let mut handle = Vec::new();
                        hex::read_bytes(&mut handle, text.as_bytes()).map(|()| handle)
                    })
                    .transpose()?;
                Ok(Thread {
                    id: ThreadId::parse(thread.required("id")?.as_bytes())?,
                    core: thread.number("core")?,
                    name: thread.attribute("name").map(Into::into),
                    handle,
                    extra: text(thread),
                })
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self { threads })
    }

    /// Appends the document.
    pub fn write(&self, out: &mut String) {
        out.push_str(DECLARATION);
        out.push_str("<threads>\n");
        for thread in &self.threads {
            let mut id = Vec::new();
            thread.id.write(&mut id);
            out.push_str("<thread id=\"");
            ascii(out, &id);
            out.push('"');
            if let Some(core) = thread.core {
                let _ = write!(out, " core=\"{core}\"");
            }
            if let Some(name) = &thread.name {
                attribute(out, "name", name);
            }
            if let Some(handle) = &thread.handle {
                let mut digits = Vec::new();
                hex::write_bytes(&mut digits, handle);
                out.push_str(" handle=\"");
                ascii(out, &digits);
                out.push('"');
            }
            match &thread.extra {
                Some(extra) => {
                    out.push('>');
                    escape(out, extra);
                    out.push_str("</thread>\n");
                }
                None => out.push_str("/>\n"),
            }
        }
        out.push_str("</threads>\n");
    }
}

/// The loaded libraries (`qXfer:libraries:read`), as targets whose
/// libraries are not SVR4 shared objects (Windows) list them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Libraries {
    /// The libraries, in order.
    pub libraries: Vec<Library>,
}

/// A loaded library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Library {
    /// Its file's name.
    pub name: String,
    /// Where it is loaded.
    pub bases: Bases,
}

/// Where a library is loaded: where each of its segments is, or each of
/// its sections. A library gives one or the other, never both.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bases {
    /// `<segment address>`: its segments' addresses, in order.
    Segments(Vec<u64>),
    /// `<section address>`: its sections' addresses, in order.
    Sections(Vec<u64>),
}

impl Libraries {
    /// A `<library-list>` document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is not
    /// `<library-list>`, a library has no name, an address does not read,
    /// or a library gives both segments and sections, or neither.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = root(xml, "library-list")?;
        let libraries = root
            .children("library")
            .map(|library| {
                let addresses = |name: &str| {
                    library
                        .children(name)
                        .map(|base| number(base.required("address")?))
                        .collect::<Result<Vec<_>, _>>()
                };
                let bases = match (addresses("segment")?, addresses("section")?) {
                    (segments, sections) if sections.is_empty() && !segments.is_empty() => {
                        Bases::Segments(segments)
                    }
                    (segments, sections) if segments.is_empty() && !sections.is_empty() => {
                        Bases::Sections(sections)
                    }
                    _ => return Err(Malformed("library")),
                };
                Ok(Library {
                    name: library.required("name")?.into(),
                    bases,
                })
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self { libraries })
    }

    /// Appends the document.
    pub fn write(&self, out: &mut String) {
        out.push_str(DECLARATION);
        out.push_str("<library-list version=\"1.0\">\n");
        for library in &self.libraries {
            out.push_str("<library");
            attribute(out, "name", &library.name);
            out.push_str(">\n");
            let (element, addresses) = match &library.bases {
                Bases::Segments(addresses) => ("segment", addresses),
                Bases::Sections(addresses) => ("section", addresses),
            };
            for address in addresses {
                let _ = writeln!(out, "<{element} address=\"{address:#x}\"/>");
            }
            out.push_str("</library>\n");
        }
        out.push_str("</library-list>\n");
    }
}

/// The loaded libraries as SVR4 systems (Linux, the BSDs) list them
/// (`qXfer:libraries-svr4:read`): the dynamic linker's `link_map`
/// entries. The program itself is not among them; `main_lm` is its entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Svr4Libraries {
    /// The program's own `link_map` entry, if given.
    pub main_lm: Option<u64>,
    /// The libraries, in the dynamic linker's order.
    pub libraries: Vec<Svr4Library>,
}

/// A library in an SVR4 library list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Svr4Library {
    /// Its file's name, as the dynamic linker has it.
    pub name: String,
    /// Its `link_map` entry.
    pub lm: u64,
    /// How far it is loaded from the addresses it was linked at
    /// (`l_addr`): its base, for a shared object linked at 0.
    pub l_addr: u64,
    /// Its dynamic section (`l_ld`).
    pub l_ld: u64,
    /// Its linker namespace (`lmid`), if given (GDB 13 and later).
    pub lmid: Option<u64>,
}

impl Svr4Libraries {
    /// A `<library-list-svr4>` document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is not
    /// `<library-list-svr4>`, or a library lacks its name, `lm`, `l_addr`
    /// or `l_ld`, or a number does not read.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = root(xml, "library-list-svr4")?;
        let libraries = root
            .children("library")
            .map(|library| {
                Ok(Svr4Library {
                    name: library.required("name")?.into(),
                    lm: number(library.required("lm")?)?,
                    l_addr: number(library.required("l_addr")?)?,
                    l_ld: number(library.required("l_ld")?)?,
                    lmid: library.number("lmid")?,
                })
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self {
            main_lm: root.number("main-lm")?,
            libraries,
        })
    }

    /// Appends the document.
    pub fn write(&self, out: &mut String) {
        out.push_str(DECLARATION);
        out.push_str("<library-list-svr4 version=\"1.0\"");
        if let Some(main_lm) = self.main_lm {
            let _ = write!(out, " main-lm=\"{main_lm:#x}\"");
        }
        out.push_str(">\n");
        for library in &self.libraries {
            out.push_str("<library");
            attribute(out, "name", &library.name);
            let _ = write!(
                out,
                " lm=\"{:#x}\" l_addr=\"{:#x}\" l_ld=\"{:#x}\"",
                library.lm, library.l_addr, library.l_ld
            );
            if let Some(lmid) = library.lmid {
                let _ = write!(out, " lmid=\"{lmid:#x}\"");
            }
            out.push_str("/>\n");
        }
        out.push_str("</library-list-svr4>\n");
    }
}

/// The auxiliary vector (`qXfer:auxv:read`): what the kernel told the
/// program at its start, as pairs of a type (`AT_ENTRY`, ...) and a value,
/// each a target word. Binary, not XML.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Auxv {
    /// The entries in order, up to and without the `AT_NULL` that ends
    /// them.
    pub entries: Vec<(u64, u64)>,
}

impl Auxv {
    /// `AT_PHDR`: where the program's headers are.
    pub const PHDR: u64 = 3;
    /// `AT_PAGESZ`: the page size.
    pub const PAGESZ: u64 = 6;
    /// `AT_BASE`: where the dynamic linker is loaded.
    pub const BASE: u64 = 7;
    /// `AT_ENTRY`: the program's entry point, where it is loaded.
    pub const ENTRY: u64 = 9;
    /// `AT_SYSINFO_EHDR`: where the vDSO is.
    pub const SYSINFO_EHDR: u64 = 33;

    /// The vector in `bytes`, of words of `width` bytes (4 or 8) in the
    /// target's order (`big_endian`), read up to its `AT_NULL` or its end.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if `width` is not 4 or 8, or the bytes end inside an
    /// entry.
    pub fn parse(bytes: &[u8], width: usize, big_endian: bool) -> Result<Self, Malformed> {
        if !matches!(width, 4 | 8) {
            return Err(Malformed("auxv word size"));
        }
        let word = |chunk: &[u8]| {
            let shift = |value: u64, byte: &u8| (value << 8) | u64::from(*byte);
            if big_endian {
                chunk.iter().fold(0, shift)
            } else {
                chunk.iter().rev().fold(0, shift)
            }
        };
        let mut entries = Vec::new();
        for pair in bytes.chunks(width * 2) {
            let (kind, value) = pair.split_at_checked(width).ok_or(Malformed("auxv"))?;
            if value.len() != width {
                return Err(Malformed("auxv"));
            }
            let kind = word(kind);
            if kind == 0 {
                break;
            }
            entries.push((kind, word(value)));
        }
        Ok(Self { entries })
    }

    /// The value of the first entry of type `kind`.
    pub fn get(&self, kind: u64) -> Option<u64> {
        self.entries
            .iter()
            .find(|(entry, _)| *entry == kind)
            .map(|(_, value)| *value)
    }

    /// Appends the vector, its `AT_NULL` last, in words of `width` bytes
    /// (4 or 8; values cut to it) in the target's order.
    pub fn write(&self, out: &mut Vec<u8>, width: usize, big_endian: bool) {
        let word = |out: &mut Vec<u8>, value: u64| {
            if big_endian {
                out.extend(
                    value
                        .to_be_bytes()
                        .iter()
                        .skip(8usize.saturating_sub(width)),
                );
            } else {
                out.extend(value.to_le_bytes().iter().take(width));
            }
        };
        for &(kind, value) in self.entries.iter().chain([&(0, 0)]) {
            word(out, kind);
            word(out, value);
        }
    }
}

/// The memory map (`qXfer:memory-map:read`): what memory there is, and
/// which of it is flash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryMap {
    /// The regions, in order.
    pub regions: Vec<Region>,
}

/// A region of the memory map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// What memory it is.
    pub kind: MemoryKind,
    /// Its first address.
    pub start: u64,
    /// Its size in bytes.
    pub length: u64,
}

/// What memory a region is.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    /// `ram`: read and written as usual.
    Ram,
    /// `rom`: read only.
    Rom,
    /// `flash`: written a block at a time, with the `vFlash` requests.
    Flash {
        /// The size of a block.
        block_size: u64,
    },
}

impl MemoryMap {
    /// A `<memory-map>` document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is not
    /// `<memory-map>`, a region's type is unknown, its start or length
    /// does not read, or flash has no block size.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = root(xml, "memory-map")?;
        let regions = root
            .children("memory")
            .map(|memory| {
                let kind = match memory.required("type")? {
                    "ram" => MemoryKind::Ram,
                    "rom" => MemoryKind::Rom,
                    "flash" => {
                        let block_size = memory
                            .children("property")
                            .find(|property| property.attribute("name") == Some("blocksize"))
                            .ok_or(Malformed("flash region"))?;
                        MemoryKind::Flash {
                            block_size: number(block_size.text.trim())?,
                        }
                    }
                    _ => return Err(Malformed("memory region")),
                };
                Ok(Region {
                    kind,
                    start: number(memory.required("start")?)?,
                    length: number(memory.required("length")?)?,
                })
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self { regions })
    }

    /// Appends the document.
    pub fn write(&self, out: &mut String) {
        out.push_str(DECLARATION);
        out.push_str(
            "<!DOCTYPE memory-map PUBLIC \"+//IDN gnu.org//DTD GDB Memory Map V1.0//EN\" \"http://sourceware.org/gdb/gdb-memory-map.dtd\">\n<memory-map>\n",
        );
        for region in &self.regions {
            let kind = match region.kind {
                MemoryKind::Ram => "ram",
                MemoryKind::Rom => "rom",
                MemoryKind::Flash { .. } => "flash",
            };
            let _ = write!(
                out,
                "<memory type=\"{kind}\" start=\"{:#x}\" length=\"{:#x}\"",
                region.start, region.length
            );
            match region.kind {
                MemoryKind::Flash { block_size } => {
                    let _ = writeln!(
                        out,
                        ">\n<property name=\"blocksize\">{block_size:#x}</property>\n</memory>"
                    );
                }
                MemoryKind::Ram | MemoryKind::Rom => out.push_str("/>\n"),
            }
        }
        out.push_str("</memory-map>\n");
    }
}

/// Data about the operating system (`qXfer:osdata:read:<type>`): a table
/// of items, as `info os` shows it. Type `processes` lists the processes,
/// with columns `pid`, `user`, `command` and `cores`; the empty type lists
/// the types.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Osdata {
    /// The table's type (`processes`).
    pub kind: String,
    /// Its rows.
    pub items: Vec<Item>,
}

/// A row of an [`Osdata`] table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// Its columns' names and values, in order.
    pub columns: Vec<(String, String)>,
}

impl Item {
    /// The value of the column `name`.
    pub fn column(&self, name: &str) -> Option<&str> {
        self.columns
            .iter()
            .find(|(column, _)| column == name)
            .map(|(_, value)| value.as_str())
    }
}

impl Osdata {
    /// An `<osdata>` document.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is not `<osdata>`
    /// or has no type, or a column has no name.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = root(xml, "osdata")?;
        let items = root
            .children("item")
            .map(|item| {
                let columns = item
                    .children("column")
                    .map(|column| Ok((column.required("name")?.into(), column.text.trim().into())))
                    .collect::<Result<_, Malformed>>()?;
                Ok(Item { columns })
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self {
            kind: root.required("type")?.into(),
            items,
        })
    }

    /// Appends the document.
    pub fn write(&self, out: &mut String) {
        out.push_str(DECLARATION);
        out.push_str("<!DOCTYPE target SYSTEM \"osdata.dtd\">\n<osdata");
        attribute(out, "type", &self.kind);
        out.push_str(">\n");
        for item in &self.items {
            out.push_str("<item>\n");
            for (name, value) in &item.columns {
                out.push_str("<column");
                attribute(out, "name", name);
                out.push('>');
                escape(out, value);
                out.push_str("</column>\n");
            }
            out.push_str("</item>\n");
        }
        out.push_str("</osdata>\n");
    }
}

/// The root of the document `xml`, which must be `name`.
fn root<'a>(xml: &'a str, name: &str) -> Result<Element<'a>, Malformed> {
    let root = Element::parse(xml)?;
    if root.name != name {
        return Err(Malformed("qXfer document"));
    }
    Ok(root)
}

/// The element's text trimmed, as GDB trims it; `None` if that is empty.
fn text(element: &Element<'_>) -> Option<String> {
    let text = element.text.trim();
    (!text.is_empty()).then(|| text.into())
}

/// Appends ` name="value"`.
fn attribute(out: &mut String, name: &str, value: &str) {
    let _ = write!(out, " {name}=\"");
    escape(out, value);
    out.push('"');
}

/// Appends ASCII bytes.
fn ascii(out: &mut String, bytes: &[u8]) {
    out.extend(bytes.iter().map(|&byte| char::from(byte)));
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::reply::ErrorCode;
    use crate::thread::Id;

    fn written(write: impl Fn(&mut String)) -> String {
        let mut out = String::new();
        write(&mut out);
        out
    }

    #[test]
    fn a_thread_list_reads_as_gdbserver_writes_it() {
        let xml = "<?xml version=\"1.0\"?>\n<threads>\n\
                   <thread id=\"p1.2\" core=\"0x3\" name=\"processor 1 [kernel]\" handle=\"0a0b\">\n  idle  \n</thread>\n\
                   <thread id=\"5\"/>\n</threads>\n";
        let threads = Threads::parse(xml).unwrap();
        let first = Thread {
            id: ThreadId::parse(b"p1.2").unwrap(),
            core: Some(3),
            name: Some("processor 1 [kernel]".into()),
            handle: Some(vec![0x0a, 0x0b]),
            extra: Some("idle".into()),
        };
        assert_eq!(threads.threads.first(), Some(&first));
        assert_eq!(
            threads
                .threads
                .get(1)
                .map(|thread| (thread.id, thread.extra.clone())),
            Some((ThreadId::thread(Id::parse(b"5").unwrap()), None))
        );
        assert_eq!(
            Threads::parse(&written(|out| threads.write(out))),
            Ok(threads)
        );
        for xml in [
            "<threads><thread/></threads>",
            "<threads><thread id=\"p1.x\"/></threads>",
            "<threads><thread id=\"1\" handle=\"abc\"/></threads>",
            "<threads><thread id=\"1\" core=\"one\"/></threads>",
            "<thread id=\"1\"/>",
        ] {
            assert!(Threads::parse(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn a_library_gives_its_segments_or_its_sections() {
        let xml = "<library-list version=\"1.0\">\
                   <library name=\"C:\\Windows\\System32\\ntoskrnl.exe\"><segment address=\"0xfffff80000001000\"/></library>\
                   <library name=\"a &amp; b.sys\"><section address=\"4096\"/><section address=\"010\"/></library>\
                   </library-list>";
        let libraries = Libraries::parse(xml).unwrap();
        assert_eq!(
            libraries.libraries,
            [
                Library {
                    name: "C:\\Windows\\System32\\ntoskrnl.exe".into(),
                    bases: Bases::Segments(vec![0xffff_f800_0000_1000]),
                },
                Library {
                    name: "a & b.sys".into(),
                    bases: Bases::Sections(vec![4096, 8]),
                },
            ]
        );
        assert_eq!(
            Libraries::parse(&written(|out| libraries.write(out))),
            Ok(libraries)
        );
        for xml in [
            "<library-list><library name=\"a\"/></library-list>",
            "<library-list><library name=\"a\"><segment address=\"1\"/><section address=\"2\"/></library></library-list>",
            "<library-list><library><segment address=\"1\"/></library></library-list>",
            "<library-list><library name=\"a\"><segment/></library></library-list>",
        ] {
            assert!(Libraries::parse(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn an_svr4_list_reads_as_gdbserver_wrote_it_and_writes_back() {
        // gdbserver 17.2, /bin/sh stopped after the dynamic linker ran.
        let xml = "<library-list-svr4 version=\"1.0\" main-lm=\"0x7ffff7ffe3c0\">\
                   <library name=\"linux-vdso.so.1\" lm=\"0x7ffff7ffe9a0\" l_addr=\"0x7ffff7fbc000\" l_ld=\"0x7ffff7fbc538\" lmid=\"0x7ffff7ffdb58\"/>\
                   <library name=\"/usr/lib/libc.so.6\" lm=\"0x7ffff7f615b0\" l_addr=\"0x7ffff7c00000\" l_ld=\"0x7ffff7e18940\" lmid=\"0x7ffff7ffdb58\"/>\
                   </library-list-svr4>";
        let list = Svr4Libraries::parse(xml).unwrap();
        assert_eq!(list.main_lm, Some(0x7fff_f7ff_e3c0));
        assert_eq!(
            list.libraries.get(1),
            Some(&Svr4Library {
                name: "/usr/lib/libc.so.6".into(),
                lm: 0x7fff_f7f6_15b0,
                l_addr: 0x7fff_f7c0_0000,
                l_ld: 0x7fff_f7e1_8940,
                lmid: Some(0x7fff_f7ff_db58),
            })
        );
        assert_eq!(
            Svr4Libraries::parse(&written(|out| list.write(out))),
            Ok(list)
        );
        // Before the dynamic linker has run: no libraries.
        assert_eq!(
            Svr4Libraries::parse("<library-list-svr4 version=\"1.0\"/>"),
            Ok(Svr4Libraries::default())
        );
        for xml in [
            "<library-list-svr4><library name=\"a\" lm=\"1\" l_addr=\"2\"/></library-list-svr4>",
            "<library-list-svr4><library lm=\"1\" l_addr=\"2\" l_ld=\"3\"/></library-list-svr4>",
            "<library-list-svr4 main-lm=\"x\"/>",
            "<library-list/>",
        ] {
            assert!(Svr4Libraries::parse(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn the_auxiliary_vector_reads_to_its_end_in_the_targets_words() {
        // gdbserver 17.2's first entries for /bin/sh (x86-64), then AT_NULL.
        let entries = vec![(33, 0x7fff_f7fb_c000), (6, 0x1000), (3, 0x5555_5555_4040)];
        let auxv = Auxv { entries };
        let mut bytes = Vec::new();
        auxv.write(&mut bytes, 8, false);
        assert_eq!(bytes.len(), 4 * 16);
        assert_eq!(bytes.get(..8), Some(&33u64.to_le_bytes()[..]));
        assert_eq!(Auxv::parse(&bytes, 8, false).as_ref(), Ok(&auxv));
        assert_eq!(auxv.get(Auxv::SYSINFO_EHDR), Some(0x7fff_f7fb_c000));
        assert_eq!(auxv.get(Auxv::ENTRY), None);
        // A 32-bit big-endian target, values cut to its words.
        let narrow = Auxv {
            entries: vec![(Auxv::ENTRY, 0x1_0000_0400)],
        };
        let mut bytes = Vec::new();
        narrow.write(&mut bytes, 4, true);
        assert_eq!(bytes, [0, 0, 0, 9, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            Auxv::parse(&bytes, 4, true).map(|auxv| auxv.get(Auxv::ENTRY)),
            Ok(Some(0x400))
        );
        // Entries after AT_NULL are not read; a cut entry is malformed.
        let mut ended = bytes.clone();
        ended.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 1]);
        assert_eq!(
            Auxv::parse(&ended, 4, true).map(|auxv| auxv.entries.len()),
            Ok(1)
        );
        for (bytes, width) in [(&bytes[..12], 4), (&bytes[..], 3)] {
            assert!(Auxv::parse(bytes, width, true).is_err(), "{width}");
        }
    }

    #[test]
    fn flash_in_the_memory_map_needs_its_block_size() {
        let xml = "<memory-map><memory type=\"ram\" start=\"0x0\" length=\"0x8000\"/>\
                   <memory type=\"flash\" start=\"0x8000\" length=\"0x1000\">\
                   <property name=\"blocksize\"> 0x100 </property></memory></memory-map>";
        let map = MemoryMap::parse(xml).unwrap();
        assert_eq!(
            map.regions,
            [
                Region {
                    kind: MemoryKind::Ram,
                    start: 0,
                    length: 0x8000,
                },
                Region {
                    kind: MemoryKind::Flash { block_size: 0x100 },
                    start: 0x8000,
                    length: 0x1000,
                },
            ]
        );
        assert_eq!(MemoryMap::parse(&written(|out| map.write(out))), Ok(map));
        for xml in [
            "<memory-map><memory type=\"flash\" start=\"0\" length=\"1\"/></memory-map>",
            "<memory-map><memory type=\"io\" start=\"0\" length=\"1\"/></memory-map>",
            "<memory-map><memory type=\"ram\" start=\"0\"/></memory-map>",
        ] {
            assert!(MemoryMap::parse(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn the_process_list_is_a_table_of_columns() {
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"osdata.dtd\">\n\
                   <osdata type=\"processes\"><item><column name=\"pid\">4</column>\
                   <column name=\"command\"> System </column></item><item/></osdata>";
        let processes = Osdata::parse(xml).unwrap();
        assert_eq!(processes.kind, "processes");
        let first = processes.items.first().unwrap();
        assert_eq!(
            (
                first.column("pid"),
                first.column("command"),
                first.column("user")
            ),
            (Some("4"), Some("System"), None)
        );
        assert_eq!(processes.items.get(1), Some(&Item::default()));
        assert_eq!(
            Osdata::parse(&written(|out| processes.write(out))),
            Ok(processes)
        );
        for xml in [
            "<osdata><item/></osdata>",
            "<osdata type=\"processes\"><item><column>4</column></item></osdata>",
            "<threads/>",
        ] {
            assert!(Osdata::parse(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn a_reader_gathers_windows_until_the_end() {
        let object = b"<target>#$}*</target>".repeat(3);
        let mut reader = Reader::new("features", "target.xml", 5, 1024);
        while let Some(request) = reader.next() {
            let Request::XferRead(read) = request else {
                panic!("{request:?}");
            };
            assert_eq!(
                (read.object, read.annex, read.length),
                ("features", "target.xml", 5)
            );
            let mut reply = Vec::new();
            XferChunk::window(&object, read.offset, read.length).write(&mut reply);
            assert_eq!(reader.feed(&reply), Ok(reply.first() == Some(&b'l')));
        }
        assert_eq!(reader.feed(b"E01"), Ok(true));
        assert_eq!(reader.finish(), object);

        // An empty last window ends the object.
        let mut reader = Reader::new("threads", "", 16, 8);
        assert_eq!(reader.feed(b"mab"), Ok(false));
        assert_eq!(
            reader.next(),
            Some(Request::XferRead(XferRead {
                object: "threads",
                annex: "",
                offset: 2,
                length: 16
            }))
        );
        assert_eq!(reader.feed(b"l"), Ok(true));
        assert_eq!(reader.next(), None);
        assert_eq!(reader.finish(), b"ab");
    }

    #[test]
    fn a_reader_stops_a_server_that_never_ends() {
        let mut reader = Reader::new("features", "target.xml", 16, 8);
        assert_eq!(reader.feed(b"mabc"), Ok(false));
        assert_eq!(reader.feed(b"m"), Err(XferError::NoProgress));

        let mut reader = Reader::new("features", "target.xml", 16, 8);
        assert_eq!(reader.feed(b"mabcd"), Ok(false));
        assert_eq!(reader.feed(b"mefghi"), Err(XferError::TooLong { limit: 8 }));
        assert_eq!(reader.finish(), b"abcd");
        // The last window too.
        assert_eq!(
            Reader::new("features", "target.xml", 16, 8).feed(b"l123456789"),
            Err(XferError::TooLong { limit: 8 })
        );

        for (reply, error) in [
            (&b""[..], XferError::Unexpected(Unexpected::Unsupported)),
            (
                b"E01",
                XferError::Unexpected(Unexpected::Error(ErrorCode::Number(1))),
            ),
            (b"OK", XferError::Unexpected(Unexpected::Ok)),
            (b"x", XferError::Malformed(Malformed("qXfer reply"))),
            (b"mab}", XferError::Malformed(Malformed("qXfer reply"))),
        ] {
            let mut reader = Reader::new("features", "target.xml", 16, 8);
            assert_eq!(reader.feed(reply), Err(error), "{reply:?}");
            assert_eq!(reader.finish(), b"");
        }
    }

    #[test]
    fn a_window_for_a_packet_size_fits_it() {
        assert_eq!(window_for(0), 1);
        assert_eq!(window_for(1), 1);
        let escaped = b"}".repeat(0x4000);
        let plain = b"a".repeat(0x4000);
        for size in [3, 16, 17, 0x4000] {
            let window = window_for(size);
            let mut reply = Vec::new();
            XferChunk::window(&escaped, 0, window).write(&mut reply);
            assert!(reply.len() <= size, "{size}");
            reply.clear();
            XferChunk::window(&plain, 0, window).write(&mut reply);
            assert_eq!(reply.len(), size);
        }
    }
}
