//! Hexadecimal as the protocol writes it: data as two digits a byte,
//! register values with `xx` for a byte the server does not have, and
//! numbers (addresses, lengths, register numbers) most significant digit
//! first, without leading zeros. Digits are written in lower case and read
//! in either.

use alloc::vec::Vec;

use crate::Malformed;

/// The lower-case digit of `nibble` (below 16).
pub(crate) fn digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

/// The value of a digit of either case.
pub(crate) fn value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The byte two digits spell.
pub(crate) fn pair(high: u8, low: u8) -> Option<u8> {
    Some((value(high)? << 4) | value(low)?)
}

/// The byte `hex` spells, if it is exactly two digits (a signal, a status).
pub(crate) fn read_byte(hex: &[u8]) -> Result<u8, Malformed> {
    match *hex {
        [high, low] => pair(high, low).ok_or(Malformed("hex byte")),
        _ => Err(Malformed("hex byte")),
    }
}

/// The number `hex` spells if it fits a byte, in as many digits as it
/// has: an exit status or a terminating signal, which gdbserver writes
/// without leading zeros (`W7`) and GDB reads with `strtoul`.
pub(crate) fn read_small(hex: &[u8]) -> Result<u8, Malformed> {
    read_number(hex)
        .ok()
        .and_then(|number| u8::try_from(number).ok())
        .ok_or(Malformed("hex byte"))
}

/// Appends `byte` as two digits.
pub(crate) fn write_byte(out: &mut Vec<u8>, byte: u8) {
    out.extend_from_slice(&[digit(byte >> 4), digit(byte & 0xf)]);
}

/// Appends `bytes` to `out`, two digits each.
pub fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        write_byte(out, byte);
    }
}

/// Appends to `out` the bytes `hex` spells, two digits each.
///
/// # Errors
///
/// [`Malformed`] if `hex` has an odd length or a character that is not a
/// digit.
pub fn read_bytes(out: &mut Vec<u8>, hex: &[u8]) -> Result<(), Malformed> {
    let (pairs, []) = hex.as_chunks::<2>() else {
        return Err(Malformed("hex data"));
    };
    out.reserve(pairs.len());
    for &[high, low] in pairs {
        out.push(pair(high, low).ok_or(Malformed("hex data"))?);
    }
    Ok(())
}

/// Appends a register value to `out`: two digits a byte, `xx` for a byte
/// not known.
pub fn write_register(out: &mut Vec<u8>, value: &[Option<u8>]) {
    out.reserve(value.len() * 2);
    for byte in value {
        match *byte {
            Some(byte) => write_byte(out, byte),
            None => out.extend_from_slice(b"xx"),
        }
    }
}

/// Appends to `out` the register value `hex` spells: two digits a byte,
/// `xx` (either case) for a byte not known.
///
/// # Errors
///
/// [`Malformed`] if `hex` has an odd length or a pair that is neither two
/// digits nor `xx`.
pub fn read_register(out: &mut Vec<Option<u8>>, hex: &[u8]) -> Result<(), Malformed> {
    let (pairs, []) = hex.as_chunks::<2>() else {
        return Err(Malformed("register value"));
    };
    out.reserve(pairs.len());
    for &[high, low] in pairs {
        out.push(match (high, low) {
            (b'x' | b'X', b'x' | b'X') => None,
            _ => Some(pair(high, low).ok_or(Malformed("register value"))?),
        });
    }
    Ok(())
}

/// Appends `number` without leading zeros (`0` for zero).
pub fn write_number(out: &mut Vec<u8>, number: u64) {
    let mut started = false;
    for byte in number.to_be_bytes() {
        for nibble in [byte >> 4, byte & 0xf] {
            if started || nibble != 0 {
                started = true;
                out.push(digit(nibble));
            }
        }
    }
    if !started {
        out.push(b'0');
    }
}

/// The number `hex` spells, leading zeros allowed.
///
/// # Errors
///
/// [`Malformed`] if `hex` is empty, holds a character that is not a digit,
/// or is more than 64 bits.
pub fn read_number(hex: &[u8]) -> Result<u64, Malformed> {
    if hex.is_empty() {
        return Err(Malformed("hex number"));
    }
    hex.iter().try_fold(0u64, |number, &digit| {
        let digit = value(digit).ok_or(Malformed("hex number"))?;
        number
            .checked_mul(16)
            .and_then(|number| number.checked_add(u64::from(digit)))
            .ok_or(Malformed("hex number"))
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn numbers_drop_leading_zeros_and_read_back() {
        for (number, text) in [
            (0, &b"0"[..]),
            (0xf, b"f"),
            (0x10, b"10"),
            (u64::MAX, b"ffffffffffffffff"),
        ] {
            let mut out = Vec::new();
            write_number(&mut out, number);
            assert_eq!(out, text);
            assert_eq!(read_number(text), Ok(number));
        }
        assert_eq!(read_number(b"00000000000000001F"), Ok(0x1f));
        assert!(read_number(b"10000000000000000").is_err());
        assert!(read_number(b"").is_err());
        assert!(read_number(b"-1").is_err());
    }

    #[test]
    fn register_values_keep_the_bytes_a_server_does_not_have() {
        let mut value = Vec::new();
        read_register(&mut value, b"0aXxff").unwrap();
        assert_eq!(value, [Some(0x0a), None, Some(0xff)]);
        let mut out = Vec::new();
        write_register(&mut out, &value);
        assert_eq!(out, b"0axxff");
        assert!(read_register(&mut Vec::new(), b"0x").is_err());
        assert!(read_bytes(&mut Vec::new(), b"xx").is_err());
        assert!(read_bytes(&mut Vec::new(), b"abc").is_err());
        let mut data = vec![];
        read_bytes(&mut data, b"DEad").unwrap();
        assert_eq!(data, [0xde, 0xad]);
    }
}
