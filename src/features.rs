//! `qSupported` features: the client's in its request
//! (`qSupported:multiprocess+;swbreak+`), the server's in its reply
//! (`PacketSize=4000;QStartNoAckMode+`). Each is a name and `+`, `-`, `?`
//! or `=value`, separated by `;`.

use alloc::vec::Vec;

use crate::{Malformed, split_once, text};

/// What a feature says.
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
}
