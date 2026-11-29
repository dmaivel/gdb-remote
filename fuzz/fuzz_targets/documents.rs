//! The documents `qXfer` reads return, on arbitrary text, as a server may
//! send them: what reads is written back and reads as itself. A target
//! description also reads back feature by feature, and its registers lay
//! out in a `g` reply by number, each where the one before ends. The
//! auxiliary vector, binary, likewise on the bytes, in every word size and
//! order.
//!
//! And the readers a client runs on what a server sends, the bytes split
//! into replies: a `qXfer` read window by window, a thread list part by
//! part, and a target description document by document. Each takes no
//! more than its limits allow and ends however the server answers. A
//! feature list kept owned reads as the borrowed one.

#![no_main]

use std::fmt::Debug;

use gdb_remote::Malformed;
use gdb_remote::features::{self, Features};
use gdb_remote::reply::{Status, ThreadList, ThreadLister, XferChunk};
use gdb_remote::target::{Caps, Description, Layout, LoadError, Loader, Part, g_layout};
use gdb_remote::xfer::{
    Auxv, Libraries, MemoryMap, Osdata, Reader, Svr4Libraries, Threads, XferError,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    owned_features(bytes);
    read_windows(bytes);
    list_threads(bytes);
    load_description(bytes);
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

/// The bytes as a feature list, kept owned: it reads as the borrowed one.
fn owned_features(bytes: &[u8]) {
    let owned = Features::parse(bytes);
    let borrowed = features::parse_list(bytes);
    assert_eq!(
        owned
            .as_ref()
            .map(|owned| owned.iter().collect::<Vec<_>>())
            .map_err(|error| *error),
        borrowed
    );
    let (Ok(owned), Ok(borrowed)) = (owned, borrowed) else {
        return;
    };
    for feature in &borrowed {
        assert_eq!(
            owned.supports(feature.name),
            features::supports(&borrowed, feature.name)
        );
        assert_eq!(
            owned.value(feature.name),
            features::value(&borrowed, feature.name)
        );
    }
    assert_eq!(
        owned.packet_size().is_some(),
        features::value(&borrowed, "PacketSize").is_some()
    );
}

/// The bytes split at each newline as the replies to a `qXfer` read: the
/// reader keeps exactly the data of the windows it took, within its limit,
/// and every window before the end adds some.
fn read_windows(bytes: &[u8]) {
    const LIMIT: usize = 64;
    let mut reader = Reader::new("features", "target.xml", 16, LIMIT);
    let mut expected = Vec::new();
    let mut before_the_end = 0;
    for reply in bytes.split(|&byte| byte == b'\n') {
        if reader.next().is_none() {
            break;
        }
        match reader.feed(reply) {
            Ok(end) => {
                let chunk = XferChunk::parse(reply).expect("a window taken reads");
                assert_eq!(end, !chunk.more);
                expected.extend_from_slice(&chunk.data);
                if end {
                    assert!(reader.next().is_none());
                    break;
                }
                before_the_end += 1;
            }
            Err(XferError::Unexpected(_)) => {
                assert!(Status::parse(reply).is_some());
                break;
            }
            Err(XferError::Malformed(error)) => {
                assert_eq!(XferChunk::parse(reply), Err(error));
                break;
            }
            Err(_) => break,
        }
    }
    let data = reader.finish();
    assert!(data.len() <= LIMIT);
    assert!(before_the_end <= data.len());
    assert_eq!(data, expected);
}

/// The bytes split at each newline as the replies to `qfThreadInfo` and
/// `qsThreadInfo`: the lister keeps the threads of the parts it took, as
/// [`ThreadList`] reads them, and takes no more parts than it allows.
fn list_threads(bytes: &[u8]) {
    const PARTS: usize = 4;
    let mut lister = ThreadLister::new(PARTS);
    let mut expected = Vec::new();
    let mut parts = 0;
    for reply in bytes.split(|&byte| byte == b'\n') {
        if lister.next().is_none() {
            break;
        }
        let result = lister.feed(reply);
        let part = ThreadList::parse(reply);
        match result {
            Ok(end) => {
                let part = part.expect("a part taken reads");
                parts += 1;
                assert_eq!(end, !part.more);
                expected.extend(part.threads);
                if end {
                    assert!(lister.next().is_none());
                    break;
                }
            }
            Err(XferError::TooLong { limit }) => {
                assert_eq!(limit, PARTS);
                parts += 1;
                expected.extend(part.expect("the last part allowed reads").threads);
                assert!(lister.next().is_none());
                break;
            }
            Err(XferError::Unexpected(_)) => {
                assert!(Status::parse(reply).is_some());
                break;
            }
            Err(XferError::Malformed(error)) => {
                assert_eq!(part, Err(error));
                break;
            }
            Err(_) => break,
        }
    }
    assert!(parts <= PARTS);
    assert_eq!(lister.finish(), expected);
}

/// The bytes split at each NUL as the documents a loader asks for, in
/// order: it takes no more bytes than its caps, ends whole or refused,
/// and a whole description lays out every register.
fn load_description(bytes: &[u8]) {
    let caps = Caps {
        depth: 3,
        total_bytes: 4096,
    };
    let mut loader = Loader::new(caps);
    let mut documents = bytes.split(|&byte| byte == 0);
    let mut fed = 0;
    let description = loop {
        let (_, left) = loader.next().expect("a document asked for until the end");
        assert_eq!(left, caps.total_bytes - fed);
        let Some(document) = documents.next() else {
            return;
        };
        match loader.feed(document) {
            Ok(None) => fed += document.len(),
            Ok(Some(description)) => {
                fed += document.len();
                assert!(fed <= caps.total_bytes);
                assert!(loader.next().is_none());
                break description;
            }
            Err(_) => {
                assert!(loader.next().is_none());
                assert_eq!(loader.feed(document), Err(LoadError::NotAsked));
                return;
            }
        }
    };
    assert_eq!(description.includes().count(), 0);
    let layout = Layout::of(&description).expect("every include in place");
    let registers = description.registers().expect("every include in place");
    assert_eq!(layout.registers.len(), registers.len());
    for register in &layout.registers {
        let index = layout
            .index_by_number(register.number)
            .expect("every number found");
        assert_eq!(
            layout.registers.get(index).map(|found| found.number),
            Some(register.number)
        );
        assert!(register.offset.saturating_add(register.size) <= layout.g_len());
    }
}
