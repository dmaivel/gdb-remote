//! The documents a `qXfer` read returns besides target descriptions
//! ([`crate::target`]): the thread list (`threads`), the loaded libraries
//! (`libraries`), the memory map (`memory-map`), and data about the
//! operating system such as its processes (`osdata`). Each reads as GDB
//! reads it and is written as gdbserver writes it; a server answers each
//! read with [`XferChunk::window`](crate::reply::XferChunk::window) over
//! the written document.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::thread::ThreadId;
use crate::xml::{Element, escape, number};
use crate::{Malformed, hex};

const DECLARATION: &str = "<?xml version=\"1.0\"?>\n";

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
}
