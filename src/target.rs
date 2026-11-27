//! Target descriptions: the XML a server sends as `target.xml` through
//! `qXfer:features:read` to name its architecture and lay out its
//! registers, and the documents that file includes (`<xi:include>`), which
//! a client asks for by name the same way.
//!
//! A client parses `target.xml`, fetches and parses each document
//! [`Description::includes`] names, puts it in place with
//! [`Description::include`], and then has every register numbered
//! ([`Description::registers`]) and where each sits in a `g` reply
//! ([`g_layout`]). A server writes its description with
//! [`Description::write`], and an included document with
//! [`Feature::write_document`].
//!
//! Type definitions (`<vector>`, `<flags>`, `<struct>`, `<union>`,
//! `<enum>`) are not kept: a register keeps its type's name.

use alloc::string::String;
use alloc::vec::Vec;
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
    use alloc::string::String;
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
}
