//! Target descriptions: the XML a server sends as `target.xml` through
//! `qXfer:features:read` to name its architecture and lay out its
//! registers, and the documents that file includes (`<xi:include>`), which
//! a client asks for by name the same way.
//!
//! A client parses `target.xml`, fetches and parses each document
//! [`Description::includes`] names, puts it in place with
//! [`Description::include`], and then has every register numbered
//! ([`Description::registers`]) and where each sits in a `g` reply
//! ([`g_layout`], or [`Layout`] owned). A [`Loader`] does the including
//! in order, within the caller's [`Caps`]. A server writes its
//! description with [`Description::write`], and an included document
//! with [`Feature::write_document`].
//!
//! Type definitions (`<vector>`, `<flags>`, `<struct>`, `<union>`,
//! `<enum>`) are not kept: a register keeps its type's name.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Write as _;

use crate::Malformed;
use crate::xml::{Element, escape};

/// A target description, or a document one includes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    /// The architecture (`i386:x86-64`, `aarch64`), if given.
    pub architecture: Option<String>,
    /// The operating system's ABI (`GNU/Linux`), if given.
    pub osabi: Option<String>,
    /// Its features and includes, in order: registers are numbered in
    /// this order.
    pub parts: Vec<Part>,
}

/// A feature, or a document to include in its place.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// A feature and its registers.
    Feature(Feature),
    /// `<xi:include href="…"/>`: the document to fetch.
    Include(String),
}

/// A feature: a named group of registers (`org.gnu.gdb.i386.core`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Feature {
    /// Its name.
    pub name: String,
    /// Its registers, in order.
    pub registers: Vec<Register>,
}

/// A register as `<reg>` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    /// Its name.
    pub name: String,
    /// Its size in bits.
    pub bitsize: u32,
    /// Its number, if given; else one more than the register before
    /// ([`Description::registers`]).
    pub regnum: Option<u64>,
    /// Its type's name, if given (else `int`).
    pub ty: Option<String>,
    /// Its group (`general`, `float`, `vector`), if given.
    pub group: Option<String>,
    /// Whether it is saved and restored around calls (`save-restore`).
    pub save_restore: bool,
}

/// A register and its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Numbered<'a> {
    /// Its number.
    pub number: u64,
    /// The feature it is in.
    pub feature: &'a str,
    /// The register.
    pub register: &'a Register,
}

/// Where a register sits in a `g` reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot<'a> {
    /// The register.
    pub register: Numbered<'a>,
    /// Its first byte's offset.
    pub offset: usize,
    /// Its size in bytes.
    pub size: usize,
}

impl Slot<'_> {
    /// Its bytes in a `g` reply, if the reply reaches them (a server may
    /// leave registers out of `g`, for `p` to read).
    pub fn value<'v>(&self, g: &'v [Option<u8>]) -> Option<&'v [Option<u8>]> {
        g.get(self.offset..self.offset.checked_add(self.size)?)
    }
}

/// The registers in `g` reply order (by number) and where each sits.
pub fn g_layout<'a>(registers: &[Numbered<'a>]) -> Vec<Slot<'a>> {
    let mut sorted: Vec<Numbered<'a>> = registers.to_vec();
    sorted.sort_by_key(|register| register.number);
    let mut offset = 0usize;
    sorted
        .into_iter()
        .map(|register| {
            let size = usize::try_from(register.register.bitsize.div_ceil(8)).unwrap_or(usize::MAX);
            let slot = Slot {
                register,
                offset,
                size,
            };
            offset = offset.saturating_add(size);
            slot
        })
        .collect()
}

/// A register and where it sits in a `g` reply, owned: a [`Slot`] that
/// does not borrow its description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterSlot {
    /// Its name.
    pub name: String,
    /// Its number.
    pub number: u64,
    /// The feature it is in.
    pub feature: String,
    /// Its size in bits.
    pub bitsize: u32,
    /// Its type's name, if given.
    pub ty: Option<String>,
    /// Its group, if given.
    pub group: Option<String>,
    /// Its first byte's offset.
    pub offset: usize,
    /// Its size in bytes: its bits rounded up to whole bytes.
    pub size: usize,
}

impl RegisterSlot {
    /// The register of `slot`, owned.
    fn of(slot: &Slot<'_>) -> Self {
        let register = slot.register.register;
        Self {
            name: register.name.clone(),
            number: slot.register.number,
            feature: slot.register.feature.into(),
            bitsize: register.bitsize,
            ty: register.ty.clone(),
            group: register.group.clone(),
            offset: slot.offset,
            size: slot.size,
        }
    }

    /// Its bytes in a `g` reply, if the reply reaches them (a server may
    /// leave registers out of `g`, for `p` to read).
    pub fn value<'v>(&self, g: &'v [Option<u8>]) -> Option<&'v [Option<u8>]> {
        g.get(self.offset..self.offset.checked_add(self.size)?)
    }
}

/// A description's registers in `g` reply order (by number) and where
/// each sits, owned: [`g_layout`] kept for the session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// The registers, by number.
    pub registers: Vec<RegisterSlot>,
}

impl Layout {
    /// The layout of `description`; `None` while documents are still to
    /// include.
    pub fn of(description: &Description) -> Option<Self> {
        let registers = description.registers()?;
        Some(Self {
            registers: g_layout(&registers).iter().map(RegisterSlot::of).collect(),
        })
    }

    /// The register named `name`, the first if several are.
    pub fn by_name(&self, name: &str) -> Option<&RegisterSlot> {
        self.registers.iter().find(|register| register.name == name)
    }

    /// The register numbered `number`, the first if several are.
    pub fn by_number(&self, number: u64) -> Option<&RegisterSlot> {
        self.registers
            .iter()
            .find(|register| register.number == number)
    }

    /// The index in [`Self::registers`] of the register named `name`, the
    /// first if several are.
    pub fn index_by_name(&self, name: &str) -> Option<usize> {
        self.registers
            .iter()
            .position(|register| register.name == name)
    }

    /// The index in [`Self::registers`] of the register numbered
    /// `number`, the first if several are.
    pub fn index_by_number(&self, number: u64) -> Option<usize> {
        self.registers
            .iter()
            .position(|register| register.number == number)
    }

    /// The bytes of a `g` reply holding every register.
    pub fn g_len(&self) -> usize {
        self.registers
            .iter()
            .map(|register| register.offset.saturating_add(register.size))
            .max()
            .unwrap_or(0)
    }
}

/// The document a target description starts from.
const ROOT: &str = "target.xml";

/// How much of a target description a [`Loader`] reads: the caller's
/// bounds on what a server sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// How many levels documents nest below `target.xml`: with 1,
    /// `target.xml`'s includes are read and theirs are refused.
    pub depth: usize,
    /// The most bytes of all the documents together.
    pub total_bytes: usize,
}

/// A target description read document by document: `target.xml`, then
/// each document it includes in order, each one's own includes read
/// before the next (depth first, in document order), and each put in
/// place ([`Description::include`]). The caller fetches each document,
/// with `qXfer:features:read` ([`crate::xfer::Reader`]). A document
/// including itself, directly or through others, is refused, as are
/// documents past the caller's [`Caps`].
#[derive(Clone, Debug)]
pub struct Loader {
    caps: Caps,
    left: usize,
    state: Loading,
}

/// Where a [`Loader`] is.
#[derive(Clone, Debug)]
enum Loading {
    /// The documents open: `target.xml` first (none before it is read),
    /// each including the next, with their annexes.
    Open(Vec<(String, Description)>),
    /// The description given whole, or a document refused.
    Ended,
}

impl Loader {
    /// A loader that has read nothing yet.
    pub fn new(caps: Caps) -> Self {
        Self {
            caps,
            left: caps.total_bytes,
            state: Loading::Open(Vec::new()),
        }
    }

    /// The next document to fetch (`target.xml` first) and the most bytes
    /// it may have; `None` once [`Self::feed`] gave the description whole,
    /// or refused a document.
    pub fn next(&self) -> Option<(&str, usize)> {
        let Loading::Open(open) = &self.state else {
            return None;
        };
        let annex = match open.last() {
            None => ROOT,
            Some((_, document)) => document.includes().next()?,
        };
        Some((annex, self.left))
    }

    /// Takes the document [`Self::next`] asked for; the description, every
    /// document in place, once this one completes it. An error other than
    /// [`LoadError::NotAsked`] ends the loading.
    ///
    /// # Errors
    ///
    /// [`LoadError::NotAsked`] if no document was asked for;
    /// [`LoadError::TooLong`] if the documents are together longer than
    /// the caps allow; [`LoadError::NotUtf8`] or [`LoadError::Malformed`]
    /// if the document does not read; [`LoadError::Cycle`] or
    /// [`LoadError::TooDeep`] if the next document it includes would
    /// include itself or nest too deep.
    pub fn feed(&mut self, document: &[u8]) -> Result<Option<Description>, LoadError> {
        let annex = self
            .next()
            .map(|(annex, _)| String::from(annex))
            .ok_or(LoadError::NotAsked)?;
        let taken = self.take(annex, document);
        if !matches!(taken, Ok(None)) {
            self.state = Loading::Ended;
        }
        taken
    }

    /// [`Self::feed`] for the document `annex`, the one asked for.
    fn take(&mut self, annex: String, document: &[u8]) -> Result<Option<Description>, LoadError> {
        self.left = self
            .left
            .checked_sub(document.len())
            .ok_or(LoadError::TooLong(self.caps.total_bytes))?;
        let Ok(text) = core::str::from_utf8(document) else {
            return Err(LoadError::NotUtf8(annex));
        };
        let description = match Description::parse(text) {
            Ok(description) => description,
            Err(error) => return Err(LoadError::Malformed { annex, error }),
        };
        let Loading::Open(open) = &mut self.state else {
            return Err(LoadError::NotAsked);
        };
        open.push((annex, description));
        // Each document whose includes are all in place goes in place in
        // the one including it, until one has an include left to read.
        while let Some((_, document)) = open.last() {
            if let Some(href) = document.includes().next() {
                if open.iter().any(|(annex, _)| annex == href) {
                    return Err(LoadError::Cycle(href.into()));
                }
                if open.len() > self.caps.depth {
                    return Err(LoadError::TooDeep(self.caps.depth));
                }
                return Ok(None);
            }
            let Some((href, document)) = open.pop() else {
                break;
            };
            let Some((_, including)) = open.last_mut() else {
                return Ok(Some(document));
            };
            including.include(&href, document);
        }
        Ok(None)
    }
}

/// Why a [`Loader`] refused a document.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// The document does not read as a target description.
    Malformed {
        /// The document's annex.
        annex: String,
        /// Why.
        error: Malformed,
    },
    /// The document, by its annex, is not UTF-8.
    NotUtf8(String),
    /// The document, by its annex, would include itself, directly or
    /// through others.
    Cycle(String),
    /// Includes nest deeper than [`Caps::depth`], given.
    TooDeep(usize),
    /// The documents are together longer than [`Caps::total_bytes`],
    /// given.
    TooLong(usize),
    /// A document fed when [`Loader::next`] asked for none: the
    /// description was given whole, or a document refused.
    NotAsked,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { annex, error } => write!(f, "{annex}: {error}"),
            Self::NotUtf8(annex) => write!(f, "{annex} is not UTF-8"),
            Self::Cycle(annex) => write!(f, "{annex} would include itself"),
            Self::TooDeep(depth) => write!(f, "includes nest deeper than {depth}"),
            Self::TooLong(bytes) => write!(f, "the description is longer than {bytes} bytes"),
            Self::NotAsked => f.write_str("no document was asked for"),
        }
    }
}

impl core::error::Error for LoadError {}

impl Description {
    /// A target description (root `<target>`) or a document one includes
    /// (root `<feature>`).
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the XML does not read, its root is neither, a
    /// feature has no name, a register no name or size, or an include no
    /// `href`.
    pub fn parse(xml: &str) -> Result<Self, Malformed> {
        let root = Element::parse(xml)?;
        let mut description = Self::default();
        match root.name {
            "feature" => description
                .parts
                .push(Part::Feature(Feature::parse(&root)?)),
            "target" => {
                for child in &root.children {
                    match child.name {
                        "architecture" => description.architecture = Some(child.text.trim().into()),
                        "osabi" => description.osabi = Some(child.text.trim().into()),
                        "feature" => description
                            .parts
                            .push(Part::Feature(Feature::parse(child)?)),
                        "xi:include" => description
                            .parts
                            .push(Part::Include(child.required("href")?.into())),
                        _ => {}
                    }
                }
            }
            _ => return Err(Malformed("target description")),
        }
        Ok(description)
    }

    /// The documents still to include, in order.
    pub fn includes(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|part| match part {
            Part::Include(href) => Some(href.as_str()),
            Part::Feature(_) => None,
        })
    }

    /// Puts `document`'s parts in place of the first include of `href`
    /// (its own includes then among this description's); whether there
    /// was one.
    pub fn include(&mut self, href: &str, document: Self) -> bool {
        let Some(at) = self
            .parts
            .iter()
            .position(|part| matches!(part, Part::Include(include) if include == href))
        else {
            return false;
        };
        self.parts.splice(at..=at, document.parts);
        true
    }

    /// Every register, numbered, in the description's order: a register
    /// without a `regnum` is one more than the register before, the first
    /// zero. `None` while documents are still to include.
    pub fn registers(&self) -> Option<Vec<Numbered<'_>>> {
        let mut next = 0u64;
        let mut out = Vec::new();
        for part in &self.parts {
            let Part::Feature(feature) = part else {
                return None;
            };
            for register in &feature.registers {
                let number = register.regnum.unwrap_or(next);
                next = number.saturating_add(1);
                out.push(Numbered {
                    number,
                    feature: &feature.name,
                    register,
                });
            }
        }
        Some(out)
    }

    /// Appends the description as a `target.xml` document.
    pub fn write(&self, out: &mut String) {
        out.push_str(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE target SYSTEM \"gdb-target.dtd\">\n<target version=\"1.0\">\n",
        );
        for (element, text) in [("architecture", &self.architecture), ("osabi", &self.osabi)] {
            if let Some(text) = text {
                let _ = write!(out, "<{element}>");
                escape(out, text);
                let _ = writeln!(out, "</{element}>");
            }
        }
        for part in &self.parts {
            match part {
                Part::Feature(feature) => feature.write(out),
                Part::Include(href) => {
                    out.push_str("<xi:include href=\"");
                    escape(out, href);
                    out.push_str("\"/>\n");
                }
            }
        }
        out.push_str("</target>\n");
    }
}

impl Feature {
    /// The feature `<feature>` gives.
    fn parse(element: &Element<'_>) -> Result<Self, Malformed> {
        Ok(Self {
            name: element.required("name")?.into(),
            registers: element
                .children("reg")
                .map(Register::parse)
                .collect::<Result<_, _>>()?,
        })
    }

    /// Appends the feature as a document of its own, for a description to
    /// include.
    pub fn write_document(&self, out: &mut String) {
        out.push_str("<?xml version=\"1.0\"?>\n<!DOCTYPE feature SYSTEM \"gdb-target.dtd\">\n");
        self.write(out);
    }

    /// Appends `<feature>` and its registers.
    fn write(&self, out: &mut String) {
        out.push_str("<feature name=\"");
        escape(out, &self.name);
        out.push_str("\">\n");
        for register in &self.registers {
            register.write(out);
        }
        out.push_str("</feature>\n");
    }
}

impl Register {
    /// The register `<reg>` gives.
    fn parse(element: &Element<'_>) -> Result<Self, Malformed> {
        let save_restore = match element.attribute("save-restore") {
            None | Some("yes") => true,
            Some("no") => false,
            Some(_) => return Err(Malformed("register")),
        };
        let bitsize = element
            .number("bitsize")?
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or(Malformed("register"))?;
        Ok(Self {
            name: element.required("name")?.into(),
            bitsize,
            regnum: element.number("regnum")?,
            ty: element.attribute("type").map(Into::into),
            group: element.attribute("group").map(Into::into),
            save_restore,
        })
    }

    /// Appends `<reg …/>`.
    fn write(&self, out: &mut String) {
        out.push_str("<reg name=\"");
        escape(out, &self.name);
        let _ = write!(out, "\" bitsize=\"{}\"", self.bitsize);
        if let Some(regnum) = self.regnum {
            let _ = write!(out, " regnum=\"{regnum}\"");
        }
        for (attribute, value) in [("type", &self.ty), ("group", &self.group)] {
            if let Some(value) = value {
                let _ = write!(out, " {attribute}=\"");
                escape(out, value);
                out.push('"');
            }
        }
        if !self.save_restore {
            out.push_str(" save-restore=\"no\"");
        }
        out.push_str("/>\n");
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// QEMU's x86-64 `target.xml`, which includes its core feature.
    const TARGET: &str = r#"<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target>
  <architecture>i386:x86-64</architecture>
  <xi:include href="i386-64bit.xml"/>
  <feature name="org.qemu.gdb.extra">
    <reg name="fs_base" bitsize="64" type="int64" regnum="57"/>
  </feature>
</target>"#;

    const CORE: &str = r#"<?xml version="1.0"?>
<!DOCTYPE feature SYSTEM "gdb-target.dtd">
<feature name="org.gnu.gdb.i386.core">
  <flags id="i386_eflags" size="4">
    <field name="CF" start="0" end="0"/>
  </flags>
  <reg name="rax" bitsize="64" type="int64"/>
  <reg name="rbx" bitsize="64" type="int64"/>
  <reg name="rip" bitsize="64" type="code_ptr" regnum="16"/>
  <reg name="eflags" bitsize="32" type="i386_eflags"/>
</feature>"#;

    #[test]
    fn includes_are_put_in_place_and_registers_numbered() {
        let mut description = Description::parse(TARGET).unwrap();
        assert_eq!(description.architecture.as_deref(), Some("i386:x86-64"));
        assert_eq!(
            description.includes().collect::<Vec<_>>(),
            ["i386-64bit.xml"]
        );
        assert_eq!(description.registers(), None);
        assert!(description.include("i386-64bit.xml", Description::parse(CORE).unwrap()));
        assert_eq!(description.includes().count(), 0);
        let registers = description.registers().unwrap();
        let numbers: Vec<(&str, u64)> = registers
            .iter()
            .map(|r| (r.register.name.as_str(), r.number))
            .collect();
        assert_eq!(
            numbers,
            [
                ("rax", 0),
                ("rbx", 1),
                ("rip", 16),
                ("eflags", 17),
                ("fs_base", 57)
            ]
        );
        assert_eq!(
            registers.first().map(|r| r.feature),
            Some("org.gnu.gdb.i386.core")
        );
    }

    #[test]
    fn a_g_reply_holds_registers_by_number() {
        let xml = r#"<target><feature name="f">
            <reg name="b" bitsize="0x20" regnum="1"/>
            <reg name="a" bitsize="16" regnum="0"/>
            <reg name="c" bitsize="12" regnum="5"/>
        </feature></target>"#;
        let description = Description::parse(xml).unwrap();
        let registers = description.registers().unwrap();
        let layout = g_layout(&registers);
        let places: Vec<(&str, usize, usize)> = layout
            .iter()
            .map(|slot| (slot.register.register.name.as_str(), slot.offset, slot.size))
            .collect();
        assert_eq!(places, [("a", 0, 2), ("b", 2, 4), ("c", 6, 2)]);
        let g = [Some(1); 7];
        assert_eq!(
            layout.get(1).and_then(|slot| slot.value(&g)),
            Some(&g[2..6])
        );
        assert_eq!(layout.get(2).and_then(|slot| slot.value(&g)), None);
    }

    #[test]
    fn a_written_description_reads_back() {
        let mut description = Description::parse(TARGET).unwrap();
        description.include("i386-64bit.xml", Description::parse(CORE).unwrap());
        if let Some(Part::Feature(feature)) = description.parts.first_mut()
            && let Some(register) = feature.registers.first_mut()
        {
            register.group = Some("general & \"more\"".into());
            register.save_restore = false;
        }
        let mut xml = String::new();
        description.write(&mut xml);
        assert_eq!(Description::parse(&xml), Ok(description.clone()));

        let Some(Part::Feature(feature)) = description.parts.first() else {
            panic!("a feature");
        };
        let mut document = String::new();
        feature.write_document(&mut document);
        let included = Description::parse(&document).unwrap();
        assert_eq!(included.parts, [Part::Feature(feature.clone())]);
    }

    #[test]
    fn broken_descriptions_are_malformed() {
        for xml in [
            "",
            "<target>",
            "<target></feature>",
            "<other/>",
            "<target/><target/>",
            "<target><feature/></target>",
            "<target><feature name=\"f\"><reg name=\"r\"/></feature></target>",
            "<target><feature name=\"f\"><reg name=\"r\" bitsize=\"x\"/></feature></target>",
            "<target><xi:include/></target>",
        ] {
            assert!(Description::parse(xml).is_err(), "{xml}");
        }
    }

    const SPLIT_TARGET: &str = r#"<target><architecture>i386:x86-64</architecture>
        <xi:include href="core.xml"/><xi:include href="extra.xml"/></target>"#;
    const SPLIT_CORE: &str = r#"<feature name="core"><reg name="rax" bitsize="64"/>
        <reg name="rip" bitsize="64" regnum="16"/><reg name="eflags" bitsize="32"/></feature>"#;
    const SPLIT_EXTRA: &str = r#"<target><xi:include href="nested.xml"/></target>"#;
    const SPLIT_NESTED: &str =
        r#"<feature name="nested"><reg name="fs_base" bitsize="64"/></feature>"#;

    const CAPS: Caps = Caps {
        depth: 8,
        total_bytes: 1 << 20,
    };

    /// The description `documents` (annex and text) make within `caps`,
    /// and the annexes in the order the loader asked for them.
    fn load(
        caps: Caps,
        documents: &[(&str, &str)],
    ) -> (Result<Description, LoadError>, Vec<String>) {
        let mut loader = Loader::new(caps);
        let mut asked = Vec::new();
        while let Some((annex, _)) = loader.next() {
            let annex = String::from(annex);
            let document = documents
                .iter()
                .find(|(name, _)| *name == annex)
                .map_or(&b""[..], |(_, text)| text.as_bytes());
            asked.push(annex.clone());
            match loader.feed(document) {
                Ok(None) => {}
                Ok(Some(description)) => {
                    assert_eq!(loader.next(), None);
                    return (Ok(description), asked);
                }
                Err(error) => {
                    assert_eq!(loader.next(), None);
                    return (Err(error), asked);
                }
            }
        }
        panic!("the loader asked for nothing before the description was whole");
    }

    /// `documents` borrowed, for [`load`].
    fn as_str(documents: &[(String, String)]) -> Vec<(&str, &str)> {
        documents
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect()
    }

    #[test]
    fn includes_are_followed_in_order_and_laid_out_by_number() {
        let (description, asked) = load(
            CAPS,
            &[
                ("target.xml", SPLIT_TARGET),
                ("core.xml", SPLIT_CORE),
                ("extra.xml", SPLIT_EXTRA),
                ("nested.xml", SPLIT_NESTED),
            ],
        );
        assert_eq!(asked, ["target.xml", "core.xml", "extra.xml", "nested.xml"]);
        let description = description.unwrap();
        assert_eq!(description.architecture.as_deref(), Some("i386:x86-64"));
        let layout = Layout::of(&description).unwrap();
        let laid: Vec<(&str, u64, usize, usize)> = layout
            .registers
            .iter()
            .map(|register| {
                (
                    register.name.as_str(),
                    register.number,
                    register.offset,
                    register.size,
                )
            })
            .collect();
        assert_eq!(
            laid,
            [
                ("rax", 0, 0, 8),
                ("rip", 16, 8, 8),
                ("eflags", 17, 16, 4),
                ("fs_base", 18, 20, 8)
            ]
        );
        assert_eq!(layout.by_name("eflags"), layout.registers.get(2));
        assert_eq!(layout.by_number(18), layout.registers.get(3));
        assert_eq!(layout.by_number(1), None);
        assert_eq!(layout.by_name("pc"), None);
        assert_eq!(layout.index_by_name("eflags"), Some(2));
        assert_eq!(layout.index_by_number(18), Some(3));
        assert_eq!(layout.index_by_number(1), None);
        assert_eq!(layout.index_by_name("pc"), None);
        assert_eq!(layout.g_len(), 28);
        assert_eq!(
            layout
                .by_name("fs_base")
                .map(|register| (register.feature.as_str(), register.bitsize)),
            Some(("nested", 64))
        );
        let g = [Some(7); 28];
        assert_eq!(
            layout
                .by_name("eflags")
                .and_then(|register| register.value(&g)),
            Some(&g[16..20])
        );
        assert_eq!(
            layout
                .by_name("fs_base")
                .and_then(|register| register.value(&g[..27])),
            None
        );
        assert_eq!(Layout::of(&Description::parse(TARGET).unwrap()), None);

        // A document's includes are read, and its registers numbered,
        // before the next document's.
        let (description, asked) = load(
            CAPS,
            &[
                (
                    "target.xml",
                    r#"<target><xi:include href="a.xml"/><xi:include href="b.xml"/></target>"#,
                ),
                (
                    "a.xml",
                    r#"<target><xi:include href="c.xml"/>
                    <feature name="a"><reg name="a" bitsize="8"/></feature></target>"#,
                ),
                (
                    "b.xml",
                    r#"<feature name="b"><reg name="b" bitsize="8"/></feature>"#,
                ),
                (
                    "c.xml",
                    r#"<feature name="c"><reg name="c" bitsize="8"/></feature>"#,
                ),
            ],
        );
        assert_eq!(asked, ["target.xml", "a.xml", "c.xml", "b.xml"]);
        let layout = Layout::of(&description.unwrap()).unwrap();
        let names: Vec<(&str, u64)> = layout
            .registers
            .iter()
            .map(|register| (register.name.as_str(), register.number))
            .collect();
        assert_eq!(names, [("c", 0), ("a", 1), ("b", 2)]);
    }

    #[test]
    fn a_cycle_a_depth_past_the_cap_and_too_many_bytes_are_refused() {
        let cycle = r#"<target><xi:include href="a.xml"/></target>"#;
        let back = r#"<target><xi:include href="target.xml"/></target>"#;
        let (result, asked) = load(CAPS, &[("target.xml", cycle), ("a.xml", back)]);
        assert_eq!(result, Err(LoadError::Cycle("target.xml".into())));
        assert_eq!(asked, ["target.xml", "a.xml"]);
        let (result, asked) = load(CAPS, &[("target.xml", back)]);
        assert_eq!(result, Err(LoadError::Cycle("target.xml".into())));
        assert_eq!(asked, ["target.xml"]);

        // Each document includes the next: documents nest `depth` levels
        // below `target.xml`, and no deeper.
        let chain = |levels: usize| -> Vec<(String, String)> {
            (0..=levels)
                .map(|level| {
                    let name = if level == 0 {
                        String::from("target.xml")
                    } else {
                        format!("{level}.xml")
                    };
                    let text = if level == levels {
                        String::from(
                            r#"<feature name="last"><reg name="r" bitsize="8"/></feature>"#,
                        )
                    } else {
                        format!(r#"<target><xi:include href="{}.xml"/></target>"#, level + 1)
                    };
                    (name, text)
                })
                .collect()
        };
        let deep = chain(CAPS.depth);
        let (result, asked) = load(CAPS, &as_str(&deep));
        let registers = result.as_ref().map(|description| {
            description
                .registers()
                .unwrap()
                .iter()
                .map(|register| register.feature)
                .collect::<Vec<_>>()
        });
        assert_eq!(registers, Ok(vec!["last"]));
        assert_eq!(asked.len(), CAPS.depth + 1);
        let deeper = chain(CAPS.depth + 1);
        let (result, asked) = load(CAPS, &as_str(&deeper));
        assert_eq!(result, Err(LoadError::TooDeep(CAPS.depth)));
        assert_eq!(asked.len(), CAPS.depth + 1);

        // Each document within the limit, together past it.
        let caps = Caps {
            depth: 8,
            total_bytes: 4096,
        };
        let big = format!(
            r#"<feature name="big"><!--{}--></feature>"#,
            "x".repeat(caps.total_bytes / 2)
        );
        let two = r#"<target><xi:include href="big.xml"/><xi:include href="big2.xml"/></target>"#;
        let (result, _) = load(
            caps,
            &[("target.xml", two), ("big.xml", &big), ("big2.xml", &big)],
        );
        assert_eq!(result, Err(LoadError::TooLong(caps.total_bytes)));
        let one = r#"<target><xi:include href="big.xml"/></target>"#;
        let (result, _) = load(caps, &[("target.xml", one), ("big.xml", &big)]);
        assert_eq!(
            result.map(|description| description.includes().count() + description.parts.len()),
            Ok(1)
        );
    }

    #[test]
    fn a_loader_takes_only_what_it_asked_for() {
        let caps = Caps {
            depth: 1,
            total_bytes: 64,
        };
        let mut loader = Loader::new(caps);
        assert_eq!(loader.next(), Some(("target.xml", 64)));
        let root = br#"<target><xi:include href="a.xml"/></target>"#;
        assert_eq!(loader.feed(root), Ok(None));
        assert_eq!(loader.next(), Some(("a.xml", 64 - root.len())));
        assert_eq!(
            loader.feed(b"\xff"),
            Err(LoadError::NotUtf8("a.xml".into()))
        );
        assert_eq!(loader.next(), None);
        assert_eq!(loader.feed(b"<target/>"), Err(LoadError::NotAsked));

        let mut loader = Loader::new(caps);
        assert!(matches!(
            loader.feed(b"<target>"),
            Err(LoadError::Malformed { annex, .. }) if annex == "target.xml"
        ));
        assert_eq!(loader.next(), None);

        let mut loader = Loader::new(caps);
        assert_eq!(loader.feed(b"<target/>"), Ok(Some(Description::default())));
        assert_eq!(loader.next(), None);
        assert_eq!(loader.feed(b"<target/>"), Err(LoadError::NotAsked));
    }
}
