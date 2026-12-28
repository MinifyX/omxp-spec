//! RFC 8785 JSON Canonicalization Scheme, restricted to what OMXP needs:
//! OMXP defines no fractional numbers (01 §5.1), so only integers within
//! ±(2^53−1) are accepted; their ES6 form is the plain decimal.

use crate::{Code, Error, Result};
use serde_json::Value;

pub fn canonicalize(v: &Value) -> Result<String> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<()> {
    match v {
        Value::Null | Value::Bool(_) => out.push_str(&v.to_string()),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) if i.unsigned_abs() < (1 << 53) => out.push_str(&i.to_string()),
            (_, Some(u)) if u < (1 << 53) => out.push_str(&u.to_string()),
            _ => {
                return Err(Error::new(
                    Code::InvalidNumber,
                    "JCS: only integers within ±(2^53−1)",
                ));
            }
        },
        // serde_json escapes exactly like ES6 JSON.stringify: \b \f \n \r \t, other
        // controls as \u00xx (lowercase hex), `"` and `\`; everything else literal.
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            // Keys sort by their UTF-16 code units (RFC 8785 §3.2.3).
            let mut entries: Vec<_> = m.iter().collect();
            entries.sort_by_cached_key(|(k, _)| k.encode_utf16().collect::<Vec<u16>>());
            out.push('{');
            for (i, (k, x)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write(x, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// JCS of `v` with the top-level members `remove` dropped: the payload of
/// policy, endorsement, receipt and tunnel-binding signatures (01 §3.1).
pub fn without(v: &Value, remove: &[&str]) -> Result<String> {
    let mut v = v.clone();
    let obj = v
        .as_object_mut()
        .ok_or_else(|| Error::new(Code::Schema, "expected object"))?;
    for k in remove {
        obj.remove(*k);
    }
    canonicalize(&v)
}
