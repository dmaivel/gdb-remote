//! The documents `qXfer` reads return, on arbitrary text, as a server may
//! send them: what reads is written back and reads as itself. A target
//! description also reads back feature by feature, and its registers lay
//! out in a `g` reply by number, each where the one before ends. The
//! auxiliary vector, binary, likewise on the bytes, in every word size and
//! order.

#![no_main]

use std::fmt::Debug;

use gdb_remote::Malformed;
use gdb_remote::target::{Description, Part, g_layout};
use gdb_remote::xfer::{Auxv, Libraries, MemoryMap, Osdata, Svr4Libraries, Threads};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    for (width, big_endian) in [(4, false), (4, true), (8, false), (8, true)] {
        if let Ok(auxv) = Auxv::parse(bytes, width, big_endian) {
            let mut written = Vec::new();
            auxv.write(&mut written, width, big_endian);
            assert_eq!(Auxv::parse(&written, width, big_endian), Ok(auxv));
        }
    }
    let Ok(xml) = std::str::from_utf8(bytes) else {
        return;
    };
    round_trip(xml, Threads::parse, Threads::write);
    round_trip(xml, Libraries::parse, Libraries::write);
    round_trip(xml, Svr4Libraries::parse, Svr4Libraries::write);
    round_trip(xml, MemoryMap::parse, MemoryMap::write);
    round_trip(xml, Osdata::parse, Osdata::write);
    let Some(description) = round_trip(xml, Description::parse, Description::write) else {
        return;
    };
    for part in &description.parts {
        if let Part::Feature(feature) = part {
            let mut document = String::new();
            feature.write_document(&mut document);
            let included = Description::parse(&document).map(|document| document.parts);
            assert_eq!(included, Ok(vec![part.clone()]));
        }
    }
    if let Some(registers) = description.registers() {
        let layout = g_layout(&registers);
        assert_eq!(layout.len(), registers.len());
        let (mut end, mut number) = (0usize, 0u64);
        for slot in &layout {
            assert_eq!(slot.offset, end);
            assert!(slot.register.number >= number);
            end = slot.offset.saturating_add(slot.size);
            number = slot.register.number;
        }
    }
});

/// The document `xml` reads as, after checking it reads the same written.
fn round_trip<T: Debug + PartialEq>(
    xml: &str,
    parse: impl Fn(&str) -> Result<T, Malformed>,
    write: impl Fn(&T, &mut String),
) -> Option<T> {
    let document = parse(xml).ok()?;
    let mut written = String::new();
    write(&document, &mut written);
    assert_eq!(parse(&written).as_ref(), Ok(&document));
    Some(document)
}
