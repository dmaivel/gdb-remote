# gdb-remote

A sans-I/O implementation of the GDB Remote Serial Protocol for Rust. It handles framing and parses and writes each supported packet in both directions, so clients and servers share the same types. I/O, threading and timeouts are left to the caller. `no_std` with `alloc`, no dependencies, no `unsafe`.

- **Framing** (`frame`): packets, notifications, acks and the interrupt byte; run-length expansion and binary escapes, undone in the same order as GDB's `remote.c`. The decoder accepts input split at any point and caps the packet size.
- **Requests** (`request`): `qSupported`, `QStartNoAckMode`, `?`, `g`, `G`, `p`, `P`, `m`, `M`, `x`, `X`, `Z`, `z`, `vCont?`, `vCont`, `c`, `s`, `H`, `qfThreadInfo`, `qsThreadInfo`, `qC`, `T`, `qXfer` reads, `qRcmd`, `qOffsets`, `qAttached`, `D`, `k`, `vMustReplyEmpty`, `!`, `vAttach`, `vKill`, `qGetTIBAddr`, and `vFile` (`open`, `close`, `pread`, `pwrite`, `fstat`, `stat`, `lstat`, `unlink`, `readlink`, `setfs`). Anything else is kept as sent, for a server to answer with the empty reply.
- **Replies** (`reply`, `stop`, `features`): `OK`, errors and the empty reply; stop replies with their thread, core, reason and registers; console output; `qSupported` features; `qXfer` chunks; thread lists; the current thread; section offsets; supported `vCont` actions; binary memory in GDB's and LLDB's formats; `vFile` results, error numbers and `struct stat`.
- **Target descriptions** (`target`): `target.xml` and the documents it includes, read and written, with registers numbered as GDB numbers them and their offsets in a `g` reply.
- **`qXfer` documents** (`xfer`): thread lists, loaded libraries, memory maps and OS data such as the process list, read the way GDB reads them and written the way gdbserver writes them, plus `XferChunk::window` for answering a read.
- **LLDB extensions** (`lldb`): `qHostInfo`, `qProcessInfo`, `qMemoryRegionInfo`, `qThreadStopInfo` and `qWatchpointSupportInfo`.

```rust
use gdb_remote::Request;
use gdb_remote::frame::{Decoder, Frame, write_packet};
use gdb_remote::reply::Status;

// A client: write a request, read the reply.
let mut body = Vec::new();
Request::ReadMemory { address: 0x401000, length: 16 }.write(&mut body);
let mut out = Vec::new();
write_packet(&mut out, &body);

let mut decoder = Decoder::new();
for frame in decoder.decode(b"+$E14#aa") {
    if let Frame::Packet(reply) = frame {
        assert!(matches!(Status::parse(&reply), Some(Status::Error(_))));
    }
}
```

The protocol is specified in GDB's manual, [*GDB Remote Serial Protocol*](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Remote-Protocol.html), and LLDB's additions in [*GDB Remote Protocol Extensions*](https://lldb.llvm.org/resources/lldbgdbremote.html).

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps
(cd fuzz && RUSTC_BOOTSTRAP=1 cargo fuzz run -s none decode -- -max_total_time=60)
(cd fuzz && RUSTC_BOOTSTRAP=1 cargo fuzz run -s none packets -- -max_total_time=60)
(cd fuzz && RUSTC_BOOTSTRAP=1 cargo fuzz run -s none documents -- -max_total_time=60)
```

The fuzz targets build with the pinned toolchain: `RUSTC_BOOTSTRAP=1` lets it accept cargo-fuzz's coverage flags, and `-s none` skips AddressSanitizer, which safe Rust doesn't need.

## Licence

MIT or Apache-2.0.
