//! I-JSON profile of 01 §5.1, checked in one streaming pass before any data
//! structure is built: size, BOM, UTF-8, depth, duplicate keys, integer-only
//! numbers within ±(2^53−1), no `\u0000`, no noncharacters. Lone surrogates are
//! rejected by serde_json itself.

use crate::{Code, Error, Result};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::cell::Cell;
use std::collections::HashSet;
use std::fmt;

pub const MAX_DEPTH: usize = 32;
const MAX_INT: i64 = (1 << 53) - 1;

/// Checks `bytes` against the OMXP JSON profile. `max_size` is the document
/// limit (1 MiB for messages, 256 KiB for policies, ...).
pub fn check(bytes: &[u8], max_size: usize) -> Result<()> {
    if bytes.len() > max_size {
        return Err(Error::new(
            Code::TooLarge,
            format!("{} > {max_size} bytes", bytes.len()),
        ));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(Error::new(Code::InvalidJson, "byte order mark"));
    }
    std::str::from_utf8(bytes).map_err(|_| Error::new(Code::InvalidJson, "invalid UTF-8"))?;
    let failure = Cell::new(None);
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let res = Node {
        depth: 0,
        failure: &failure,
    }
    .deserialize(&mut de)
    .and_then(|_| de.end());
    match (res, failure.take()) {
        (Ok(()), _) => Ok(()),
        (Err(e), Some(code)) => Err(Error::new(code, e.to_string())),
        (Err(e), None) => Err(Error::new(Code::InvalidJson, e.to_string())),
    }
}

/// `check` followed by a typed parse.
pub fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8], max_size: usize) -> Result<T> {
    check(bytes, max_size)?;
    serde_json::from_slice(bytes).map_err(|e| Error::new(Code::Schema, e.to_string()))
}

struct Node<'a> {
    depth: usize,
    failure: &'a Cell<Option<Code>>,
}

impl Node<'_> {
    fn fail<E: de::Error>(&self, code: Code, msg: &str) -> E {
        self.failure.set(Some(code));
        E::custom(msg)
    }

    fn check_str<E: de::Error>(&self, s: &str) -> std::result::Result<(), E> {
        for c in s.chars() {
            let u = c as u32;
            if u == 0 || (0xFDD0..=0xFDEF).contains(&u) || (u & 0xFFFE) == 0xFFFE {
                return Err(self.fail(Code::InvalidString, "NUL or noncharacter in string"));
            }
        }
        Ok(())
    }

    fn child(&self) -> Node<'_> {
        Node {
            depth: self.depth + 1,
            failure: self.failure,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an OMXP JSON value")
    }

    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<(), E> {
        if v.unsigned_abs() > MAX_INT as u64 {
            return Err(self.fail(Code::InvalidNumber, "integer out of range"));
        }
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<(), E> {
        if v > MAX_INT as u64 {
            return Err(self.fail(Code::InvalidNumber, "integer out of range"));
        }
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<(), E> {
        Err(self.fail(Code::InvalidNumber, "fractional or exponent number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<(), E> {
        self.check_str(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        if self.depth + 1 > MAX_DEPTH {
            return Err(self.fail(Code::TooDeep, "nesting deeper than 32"));
        }
        while seq.next_element_seed(self.child())?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        if self.depth + 1 > MAX_DEPTH {
            return Err(self.fail(Code::TooDeep, "nesting deeper than 32"));
        }
        let mut keys = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            self.check_str::<A::Error>(&k)?;
            if !keys.insert(k) {
                return Err(self.fail(Code::DuplicateKey, "duplicate object key"));
            }
            map.next_value_seed(self.child())?;
        }
        Ok(())
    }
}
