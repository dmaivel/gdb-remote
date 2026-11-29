//! `qSupported` features: the client's in its request
//! (`qSupported:multiprocess+;swbreak+`), the server's in its reply
//! (`PacketSize=4000;QStartNoAckMode+`). Each is a name and `+`, `-`, `?`
//! or `=value`, separated by `;`.
//!
//! [`parse_list`] reads a list borrowing it; [`Features`] keeps one owned,
//! as a client keeps the server's for the session.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Malformed, hex, split_once, text};

/// What a feature says.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support<'a> {
    /// `+`: supported.
    Yes,
    /// `-`: not supported.
    No,
    /// `?`: may be supported; ask.
    Query,
    /// `=value`: supported, with a value (`PacketSize=4000`).
    Value(&'a str),
}

/// One feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feature<'a> {
    /// Its name.
    pub name: &'a str,
    /// What it says.
    pub support: Support<'a>,
}

impl<'a> Feature<'a> {
    /// `bytes` as a feature.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it has no name, no `+`, `-`, `?` or `=`, or is not
    /// text.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Malformed> {
        let (name, support) = if let Some((name, value)) = split_once(bytes, b'=') {
            (name, Support::Value(text(value, "feature")?))
        } else {
            match bytes.split_last() {
                Some((b'+', name)) => (name, Support::Yes),
                Some((b'-', name)) => (name, Support::No),
                Some((b'?', name)) => (name, Support::Query),
                _ => return Err(Malformed("feature")),
            }
        };
        if name.is_empty() {
            return Err(Malformed("feature"));
        }
        Ok(Self {
            name: text(name, "feature")?,
            support,
        })
    }

    /// Appends the feature.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.name.as_bytes());
        match self.support {
            Support::Yes => out.push(b'+'),
            Support::No => out.push(b'-'),
            Support::Query => out.push(b'?'),
            Support::Value(value) => {
                out.push(b'=');
                out.extend_from_slice(value.as_bytes());
            }
        }
    }
}

/// The features of a `;`-separated list: a `qSupported` request's after
/// its `:`, or a server's reply. Empty is none.
///
/// # Errors
///
/// [`Malformed`] if one is not a feature.
pub fn parse_list(list: &[u8]) -> Result<Vec<Feature<'_>>, Malformed> {
    if list.is_empty() {
        return Ok(Vec::new());
    }
    list.split(|&byte| byte == b';')
        .map(Feature::parse)
        .collect()
}

/// Appends `features`, separated by `;`.
pub fn write_list(out: &mut Vec<u8>, features: &[Feature<'_>]) {
    for (n, feature) in features.iter().enumerate() {
        if n > 0 {
            out.push(b';');
        }
        feature.write(out);
    }
}

/// The value of feature `name` among `features`, if it has one.
pub fn value<'a>(features: &[Feature<'a>], name: &str) -> Option<&'a str> {
    features.iter().find_map(|feature| match feature.support {
        Support::Value(value) if feature.name == name => Some(value),
        Support::Value(_) | Support::Yes | Support::No | Support::Query => None,
    })
}

/// Whether `features` say `name+`.
pub fn supports(features: &[Feature<'_>], name: &str) -> bool {
    features
        .iter()
        .any(|feature| feature.name == name && feature.support == Support::Yes)
}

/// The feature that says the most bytes a packet's body may hold, the
/// frame and checksum aside: the server's in its `qSupported` reply.
const PACKET_SIZE: &str = "PacketSize";

/// Appends `PacketSize=` and `size` in hexadecimal, as a server's
/// `qSupported` reply says the most bytes a packet's body may hold.
pub fn write_packet_size(out: &mut Vec<u8>, size: usize) {
    out.extend_from_slice(PACKET_SIZE.as_bytes());
    out.push(b'=');
    hex::write_number(out, u64::try_from(size).unwrap_or(u64::MAX));
}

/// What a feature says, owned: a [`Support`] that does not borrow its
/// list.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedSupport {
    /// `+`: supported.
    Yes,
    /// `-`: not supported.
    No,
    /// `?`: may be supported; ask.
    Query,
    /// `=value`: supported, with a value.
    Value(String),
}

impl From<Support<'_>> for OwnedSupport {
    fn from(support: Support<'_>) -> Self {
        match support {
            Support::Yes => Self::Yes,
            Support::No => Self::No,
            Support::Query => Self::Query,
            Support::Value(value) => Self::Value(value.into()),
        }
    }
}

impl OwnedSupport {
    /// The support, borrowed.
    fn borrowed(&self) -> Support<'_> {
        match self {
            Self::Yes => Support::Yes,
            Self::No => Support::No,
            Self::Query => Support::Query,
            Self::Value(value) => Support::Value(value),
        }
    }
}

/// A list of features, owned and in order: what [`parse_list`] reads,
/// kept without borrowing the reply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Features {
    features: Vec<(String, OwnedSupport)>,
}

impl Features {
    /// The features of a `;`-separated list, as [`parse_list`] reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if one is not a feature.
    pub fn parse(list: &[u8]) -> Result<Self, Malformed> {
        if list.is_empty() {
            return Ok(Self::default());
        }
        let features = list
            .split(|&byte| byte == b';')
            .map(|bytes| {
                let feature = Feature::parse(bytes)?;
                Ok((feature.name.into(), feature.support.into()))
            })
            .collect::<Result<_, Malformed>>()?;
        Ok(Self { features })
    }

    /// The features, in order, borrowed: for [`write_list`] and the
    /// functions on a borrowed list.
    pub fn iter(&self) -> impl Iterator<Item = Feature<'_>> {
        self.features.iter().map(|(name, support)| Feature {
            name,
            support: support.borrowed(),
        })
    }

    /// Whether the list says `name+`, as [`supports`] reads it.
    pub fn supports(&self, name: &str) -> bool {
        self.features
            .iter()
            .any(|(feature, support)| feature == name && *support == OwnedSupport::Yes)
    }

    /// The value of feature `name`, if it has one, as [`value`] reads it.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.features
            .iter()
            .find_map(|(feature, support)| match support {
                OwnedSupport::Value(value) if feature == name => Some(value.as_str()),
                OwnedSupport::Value(_)
                | OwnedSupport::Yes
                | OwnedSupport::No
                | OwnedSupport::Query => None,
            })
    }

    /// `PacketSize`, the most bytes a packet's body may hold (the frame
    /// and checksum aside), in hexadecimal; `None` if the list does not
    /// give it. A size past what `usize` holds is `usize::MAX`.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if its value is not a hexadecimal number of at most
    /// 64 bits.
    pub fn packet_size(&self) -> Option<Result<usize, Malformed>> {
        self.value(PACKET_SIZE).map(|size| {
            hex::read_number(size.as_bytes())
                .map(|size| usize::try_from(size).unwrap_or(usize::MAX))
                .map_err(|_| Malformed("PacketSize"))
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn a_servers_features_read_and_write_back() {
        let reply =
            b"PacketSize=4000;QStartNoAckMode+;multiprocess-;qXfer:features:read+;vContSupported?";
        let features = parse_list(reply).unwrap();
        assert_eq!(value(&features, "PacketSize"), Some("4000"));
        assert!(supports(&features, "QStartNoAckMode"));
        assert!(supports(&features, "qXfer:features:read"));
        assert!(!supports(&features, "multiprocess"));
        assert_eq!(
            features.last(),
            Some(&Feature {
                name: "vContSupported",
                support: Support::Query
            })
        );
        let mut out = Vec::new();
        write_list(&mut out, &features);
        assert_eq!(out, reply);
    }

    #[test]
    fn features_need_a_name_and_a_mark() {
        assert_eq!(parse_list(b""), Ok(Vec::new()));
        assert!(parse_list(b"+").is_err());
        assert!(parse_list(b"swbreak").is_err());
        assert!(parse_list(b"a+;;b+").is_err());
        assert!(parse_list(b"=4000").is_err());
    }

    #[test]
    fn owned_features_read_as_borrowed_ones_do() {
        let reply = b"PacketSize=4000;QStartNoAckMode+;multiprocess-;qXfer:features:read+;multiprocess+;vContSupported?";
        let features = Features::parse(reply).unwrap();
        assert_eq!(features.packet_size(), Some(Ok(0x4000)));
        assert_eq!(features.value("PacketSize"), Some("4000"));
        assert_eq!(features.value("QStartNoAckMode"), None);
        assert!(features.supports("QStartNoAckMode"));
        assert!(features.supports("multiprocess"));
        assert!(!features.supports("vContSupported"));
        assert!(!features.supports("swbreak"));
        let borrowed = parse_list(reply).unwrap();
        assert_eq!(features.iter().collect::<Vec<_>>(), borrowed);
        let mut out = Vec::new();
        write_list(&mut out, &features.iter().collect::<Vec<_>>());
        assert_eq!(out, reply);

        assert_eq!(Features::parse(b""), Ok(Features::default()));
        assert_eq!(Features::parse(b"a+;;b+"), Err(Malformed("feature")));
        assert_eq!(Features::default().packet_size(), None);
        for size in [
            &b"PacketSize=zz"[..],
            b"PacketSize=",
            b"PacketSize=10000000000000000",
        ] {
            assert_eq!(
                Features::parse(size).unwrap().packet_size(),
                Some(Err(Malformed("PacketSize")))
            );
        }
    }

    #[test]
    fn a_packet_size_is_written_in_hexadecimal() {
        for (size, written) in [(0x4000, &b"PacketSize=4000"[..]), (0, b"PacketSize=0")] {
            let mut out = Vec::new();
            write_packet_size(&mut out, size);
            assert_eq!(out, written);
            assert_eq!(Features::parse(&out).unwrap().packet_size(), Some(Ok(size)));
        }
    }
}
