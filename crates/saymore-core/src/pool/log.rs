// SPDX-License-Identifier: AGPL-3.0-only
//! Replaying a log from genesis, choosing between two valid logs, and merging them (D33).

use super::*;

/// Builds the state from a full log, then settles suspensions as of `now`.
pub fn replay(ops: &[Op], now: u64) -> Result<PoolState, Error> {
    let Some(first) = ops.first() else {
        return Err(Error::Empty);
    };
    let OpKind::Genesis { key } = &first.body.kind else {
        return Err(Error::NotNext);
    };
    let b = &first.body;
    if b.pool != pool_id(key) || b.prev != [0; 32] || b.seq != 0 {
        return Err(Error::NotNext);
    }
    if first.sigs.len() != 1 || &first.sigs[0].0 != key {
        return Err(Error::BadSigners);
    }
    check_sigs(first, &b.encode())?;
    let mut s = PoolState {
        pool: b.pool,
        head: b.hash(),
        seq: 0,
        head_ts: b.ts,
        keys: alloc::vec![KeyInfo {
            key: *key,
            role: Role::Device,
            added_ts: b.ts
        }],
        recovery: None,
        suspensions: Vec::new(),
        removed: Vec::new(),
        hubs: Vec::new(),
        admits: Vec::new(),
        boxes: Vec::new(),
    };
    for op in &ops[1..] {
        s = s.apply(op)?;
    }
    s.settle(now);
    Ok(s)
}

/// Fork choice between two valid logs of the same pool: the longer one wins; at equal length,
/// the one whose first differing operation has the lower hash. (Interim rule; docs/PLAN.md §5.)
pub fn prefer<'a>(a: &'a [Op], b: &'a [Op]) -> &'a [Op] {
    if a.len() != b.len() {
        return if a.len() > b.len() { a } else { b };
    }
    for (x, y) in a.iter().zip(b) {
        let (hx, hy) = (x.hash(), y.hash());
        if hx != hy {
            return if hx < hy { a } else { b };
        }
    }
    a
}

/// Combines two valid logs of the same pool: the preferred one, plus every join from the other
/// whose admit the preferred one hasn't used yet, re-appended in order (D33). Joins are the
/// only operations anyone can move to another branch; others on the losing branch are dropped,
/// and their authors redo them.
pub fn merge(a: &[Op], b: &[Op], now: u64) -> Result<Vec<Op>, Error> {
    let win = prefer(a, b);
    let lose = if core::ptr::eq(win, a) { b } else { a };
    let mut out = win.to_vec();
    let mut st = replay(&out, now)?;
    for op in lose {
        let OpKind::Join { t, .. } = &op.body.kind else {
            continue;
        };
        if out.iter().any(|o| o.body.kind == op.body.kind) {
            continue;
        }
        let moved = Op {
            body: OpBody {
                pool: st.pool,
                prev: st.head,
                seq: st.seq + 1,
                ts: core::cmp::max(st.head_ts, *t),
                kind: op.body.kind.clone(),
            },
            sigs: Vec::new(),
        };
        if let Ok(next) = st.apply(&moved) {
            st = next;
            out.push(moved);
        }
    }
    Ok(out)
}
