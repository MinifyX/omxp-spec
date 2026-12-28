//! Who may sign and who may deliver (01 §3.3, §3.6, §3.7) and freshness.

use crate::model::{Class, Delegate, Policy, local_of};
use crate::{Code, Error, MAX_AGE_FUTURE, MAX_AGE_PAST, Result, parse_time};

/// `*` matches any run of characters (01 §3.6).
/// Greedy matcher with one backtrack point: O(len(p)·len(s)), no blow-up on
/// hostile patterns from a remote policy.
pub fn glob(pattern: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pattern.chars().collect(), s.chars().collect());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Does delegate entry `d` cover a message from `from` of `class` at `now`?
pub fn delegate_covers(d: &Delegate, from: &str, class: Class, now: i64) -> bool {
    let local = local_of(from);
    let local_ok = d
        .local_parts
        .as_ref()
        .is_none_or(|lp| lp.iter().any(|p| glob(p, local)));
    // Absent `classes` means every class except `verification`.
    let class_ok = match &d.classes {
        Some(c) => c.contains(&class),
        None => class != Class::Verification,
    };
    let time_ok = d
        .expires
        .as_deref()
        .is_none_or(|e| parse_time(e).is_ok_and(|e| now <= e));
    local_ok && class_ok && time_ok
}

/// May `signer` sign a message `from`/`class` of the author domain? (01 §3.3)
pub fn may_sign(author: &Policy, signer: &str, from: &str, class: Class, now: i64) -> Result<()> {
    if signer == author.domain
        || author
            .delegates
            .iter()
            .any(|d| d.domain == signer && delegate_covers(d, from, class, now))
    {
        Ok(())
    } else {
        Err(Error::new(
            Code::Unauthorized,
            format!("{signer} may not sign for {from} ({})", class.as_str()),
        ))
    }
}

/// May `delivering` deliver a message `from`/`class`? Author, its `operator`
/// or a covering delegate (01 §3.7 rule 1).
pub fn may_deliver(
    author: &Policy,
    delivering: &str,
    from: &str,
    class: Class,
    now: i64,
) -> Result<()> {
    if author.operator.as_deref() == Some(delivering) {
        return Ok(());
    }
    may_sign(author, delivering, from, class, now).map_err(|_| {
        Error::new(
            Code::Unauthorized,
            format!("{delivering} may not deliver for {from}"),
        )
    })
}

/// Freshness of a message `date` or binding `created` (01 §3.7 rule 3, 06 §5.4).
pub fn check_fresh(timestamp: &str, now: i64) -> Result<()> {
    let t = parse_time(timestamp)?;
    if t < now - MAX_AGE_PAST {
        return Err(Error::new(
            Code::Stale,
            format!("{timestamp} is more than 7 days old"),
        ));
    }
    if t > now + MAX_AGE_FUTURE {
        return Err(Error::new(
            Code::Future,
            format!("{timestamp} is more than 24 hours ahead"),
        ));
    }
    Ok(())
}
