//! Every packet parser on arbitrary bodies, as a peer may send them: what
//! reads is written back and reads as itself. And a server's `qXfer`
//! window over the rest of a body, at the offset and length its first two
//! bytes give: the object's bytes from there, as many as fit escaped. And
//! a body checked against each request's expectation: what it gives back
//! is the body, nothing, or the status it is.

#![no_main]

use gdb_remote::Request;
use gdb_remote::features;
use gdb_remote::lldb::{KeyValues, MemoryRegion};
use gdb_remote::reply::{
    BinaryUpload, Expect, FileReply, FileStat, Offsets, ResumeActions, Status, ThreadList,
    Unexpected, XferChunk, parse_binary_memory, parse_current_thread, write_binary_memory,
    write_current_thread,
};
use gdb_remote::stop::StopReply;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    let mut out = Vec::new();
    if let Ok(request) = Request::parse(body) {
        match request.unknown_name() {
            Some(name) => assert!(body.starts_with(name.as_bytes())),
            None => assert!(!matches!(request, Request::Unknown(_))),
        }
        request.write(&mut out);
        let again = Request::parse(&out);
        assert_eq!(again.as_ref().map(Request::expects), Ok(request.expects()));
        assert_eq!(again, Ok(request));
    }
    out.clear();
    if let Ok(reply) = StopReply::parse(body) {
        assert!(reply.is_stop() || !reply.is_end());
        assert!(reply.thread().is_none() || reply.is_stop());
        reply.write(&mut out);
        assert_eq!(StopReply::parse(&out), Ok(reply));
    }
    let status = Status::parse(body);
    for expect in [Expect::Ok, Expect::Data, Expect::Stop, Expect::Nothing] {
        match expect.check(body) {
            Ok(data) if status.is_some() => assert!(data.is_empty()),
            Ok(data) => assert_eq!(data, body),
            Err(Unexpected::Data(data)) => assert!(data == body && status.is_none()),
            Err(_) => assert!(status.is_some()),
        }
    }
    out.clear();
    if let Some(status) = Status::parse(body) {
        status.write(&mut out);
        assert_eq!(Status::parse(&out), Some(status));
    }
    out.clear();
    if let Ok(list) = features::parse_list(body) {
        features::write_list(&mut out, &list);
        assert_eq!(features::parse_list(&out), Ok(list));
    }
    out.clear();
    if let Ok(chunk) = XferChunk::parse(body) {
        chunk.write(&mut out);
        assert_eq!(XferChunk::parse(&out), Ok(chunk));
    }
    out.clear();
    if let Ok(list) = ThreadList::parse(body) {
        list.write(&mut out);
        assert_eq!(ThreadList::parse(&out), Ok(list));
    }
    out.clear();
    if let Ok(thread) = parse_current_thread(body) {
        write_current_thread(&mut out, &thread);
        assert_eq!(parse_current_thread(&out), Ok(thread));
    }
    out.clear();
    if let Ok(offsets) = Offsets::parse(body) {
        offsets.write(&mut out);
        assert_eq!(Offsets::parse(&out), Ok(offsets));
    }
    out.clear();
    if let Ok(actions) = ResumeActions::parse(body) {
        actions.write(&mut out);
        assert_eq!(ResumeActions::parse(&out), Ok(actions));
    }
    out.clear();
    if let Ok(reply) = FileReply::parse(body) {
        assert_eq!(reply.result().is_ok(), reply.result >= 0);
        reply.write(&mut out);
        assert_eq!(FileReply::parse(&out), Ok(reply));
    }
    for dialect in [BinaryUpload::Gdb, BinaryUpload::Lldb] {
        out.clear();
        if let Ok(data) = parse_binary_memory(body, dialect) {
            write_binary_memory(&mut out, &data, dialect);
            assert_eq!(parse_binary_memory(&out, dialect), Ok(data));
        }
    }
    out.clear();
    if let Ok(pairs) = KeyValues::parse(body) {
        pairs.write(&mut out);
        assert_eq!(KeyValues::parse(&out), Ok(pairs));
    }
    out.clear();
    if let Ok(region) = MemoryRegion::parse(body) {
        region.write(&mut out);
        assert_eq!(MemoryRegion::parse(&out), Ok(region));
    }
    out.clear();
    if let Ok(stat) = FileStat::parse(body) {
        stat.write(&mut out);
        assert_eq!(out, body);
    }
    if let [offset, length, object @ ..] = body {
        let chunk = XferChunk::window(object, u64::from(*offset), u64::from(*length));
        let from = object.get(usize::from(*offset)..).unwrap_or_default();
        assert!(from.starts_with(&chunk.data));
        assert_eq!(chunk.more, chunk.data.len() < from.len());
        assert_eq!(chunk.data.is_empty(), *length == 0 || from.is_empty());
        out.clear();
        chunk.write(&mut out);
        assert!(out.len() <= usize::from(*length).max(2) + 1);
    }
});
