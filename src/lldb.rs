//! LLDB's extensions a server answers for lldb: what the target is
//! (`qHostInfo`, `qProcessInfo`), what memory is where
//! (`qMemoryRegionInfo`) and how many watchpoints it has
//! (`qWatchpointSupportInfo`, `num`). Their replies are `key:value;` pairs
//! ([`KeyValues`]); the keys are LLDB's (its `lldbgdbremote` document).
//! `qThreadStopInfo` is answered with a stop reply ([`crate::stop`]).

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Malformed, hex, split_once, text};

/// `key:value;` pairs, in order: a `qHostInfo` or `qProcessInfo` reply.
/// Among the keys: `triple` (the target triple, hex-encoded:
/// [`get_hex`](Self::get_hex), [`push_hex`](Self::push_hex)), `ostype`,
/// `vendor`, `endian` (`little`), and `ptrsize` (decimal in `qHostInfo`,
/// hexadecimal in `qProcessInfo`). A value holds no `;`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyValues {
    /// The pairs.
    pub pairs: Vec<(String, String)>,
}

impl KeyValues {
    /// `key:value;` pairs.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if a pair has no `:` or is not UTF-8.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let pairs = body
            .split(|&byte| byte == b';')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = split_once(pair, b':').ok_or(Malformed("key:value pair"))?;
                Ok((
                    text(key, "key:value pair")?.into(),
                    text(value, "key:value pair")?.into(),
                ))
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self { pairs })
    }

    /// The value of `key` (the first, if it is repeated).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// The bytes a hex-encoded value of `key` holds (`triple`, `hostname`).
    pub fn get_hex(&self, key: &str) -> Option<Result<Vec<u8>, Malformed>> {
        self.get(key).map(|value| {
            let mut bytes = Vec::new();
            hex::read_bytes(&mut bytes, value.as_bytes()).map(|()| bytes)
        })
    }

    /// Adds `key` with `value`.
    pub fn push(&mut self, key: &str, value: &str) {
        self.pairs.push((key.into(), value.into()));
    }

    /// Adds `key` with `value` hex-encoded, as LLDB sends text that may
    /// hold any byte.
    pub fn push_hex(&mut self, key: &str, value: &[u8]) {
        let mut digits = Vec::new();
        hex::write_bytes(&mut digits, value);
        self.pairs.push((
            key.into(),
            digits.iter().map(|&digit| char::from(digit)).collect(),
        ));
    }

    /// Appends the pairs.
    pub fn write(&self, out: &mut Vec<u8>) {
        for (key, value) in &self.pairs {
            out.extend_from_slice(key.as_bytes());
            out.push(b':');
            out.extend_from_slice(value.as_bytes());
            out.push(b';');
        }
    }
}

/// What may be done with a region's memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Permissions {
    /// `r`.
    pub read: bool,
    /// `w`.
    pub write: bool,
    /// `x`.
    pub execute: bool,
}

/// The `qMemoryRegionInfo` reply: the region an address is in, or the
/// unmapped stretch from it to the next region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Its first address.
    pub start: u64,
    /// Its size in bytes.
    pub size: u64,
    /// What may be done with it; `None` when it is not mapped. A server
    /// that cannot tell says all three.
    pub permissions: Option<Permissions>,
    /// Its name (a mapped file's path), if it has one.
    pub name: Option<Vec<u8>>,
}

impl MemoryRegion {
    /// `start:…;size:…;` and the optional `permissions:` and `name:`;
    /// other keys are ignored.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if the pairs do not read, `start` or `size` is
    /// missing or not hexadecimal, a permission is not `r`, `w` or `x`, or
    /// the name is not hex.
    pub fn parse(body: &[u8]) -> Result<Self, Malformed> {
        let pairs = KeyValues::parse(body)?;
        let number = |key| {
            pairs
                .get(key)
                .ok_or(Malformed("memory region"))
                .and_then(|value| hex::read_number(value.as_bytes()))
        };
        let permissions = pairs
            .get("permissions")
            .map(|letters| {
                letters
                    .chars()
                    .try_fold(Permissions::default(), |mut permissions, letter| {
                        match letter {
                            'r' => permissions.read = true,
                            'w' => permissions.write = true,
                            'x' => permissions.execute = true,
                            _ => return Err(Malformed("memory region permissions")),
                        }
                        Ok(permissions)
                    })
            })
            .transpose()?;
        Ok(Self {
            start: number("start")?,
            size: number("size")?,
            permissions,
            name: pairs.get_hex("name").transpose()?,
        })
    }

    /// Appends the reply.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"start:");
        hex::write_number(out, self.start);
        out.extend_from_slice(b";size:");
        hex::write_number(out, self.size);
        out.push(b';');
        if let Some(permissions) = self.permissions {
            out.extend_from_slice(b"permissions:");
            for (allowed, letter) in [
                (permissions.read, b'r'),
                (permissions.write, b'w'),
                (permissions.execute, b'x'),
            ] {
                if allowed {
                    out.push(letter);
                }
            }
            out.push(b';');
        }
        if let Some(name) = &self.name {
            out.extend_from_slice(b"name:");
            hex::write_bytes(out, name);
            out.push(b';');
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn host_info_is_pairs_with_hex_text() {
        let mut info = KeyValues::default();
        info.push_hex("triple", b"x86_64-pc-windows-msvc");
        info.push("ptrsize", "8");
        info.push("endian", "little");
        let mut out = Vec::new();
        info.write(&mut out);
        assert_eq!(
            out,
            b"triple:7838365f36342d70632d77696e646f77732d6d737663;ptrsize:8;endian:little;"
        );
        let read = KeyValues::parse(&out).unwrap();
        assert_eq!(
            read.get_hex("triple"),
            Some(Ok(b"x86_64-pc-windows-msvc".to_vec()))
        );
        assert_eq!(read.get("ptrsize"), Some("8"));
        assert_eq!(read.get("ostype"), None);
        assert_eq!(read, info);
        assert!(KeyValues::parse(b"ptrsize8;").is_err());
        assert_eq!(KeyValues::parse(b""), Ok(KeyValues::default()));
    }

    #[test]
    fn a_region_without_permissions_is_unmapped() {
        let mapped = MemoryRegion::parse(
            b"start:fffff80000000000;size:1000;permissions:rx;name:2f6e746f736b726e6c2e657865;type:stack;",
        )
        .unwrap();
        assert_eq!(
            mapped,
            MemoryRegion {
                start: 0xffff_f800_0000_0000,
                size: 0x1000,
                permissions: Some(Permissions {
                    read: true,
                    write: false,
                    execute: true,
                }),
                name: Some(b"/ntoskrnl.exe".to_vec()),
            }
        );
        let unmapped = MemoryRegion::parse(b"start:2;size:fffffffe;").unwrap();
        assert_eq!(unmapped.permissions, None);
        for region in [mapped, unmapped] {
            let mut out = Vec::new();
            region.write(&mut out);
            assert_eq!(MemoryRegion::parse(&out), Ok(region));
        }
        for body in [
            &b"size:1;"[..],
            b"start:0;size:1;permissions:rwz;",
            b"start:0;size:x;",
            b"start:0;size:1;name:2;",
        ] {
            assert!(MemoryRegion::parse(body).is_err(), "{body:?}");
        }
    }
}
