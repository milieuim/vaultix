//! Select one source per (host/recipient group, cache key).
//! This file is compiled by Cargo and verified directly as a library by Verus.

#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

use std::collections::BTreeMap;

#[cfg(verus_only)]
use vstd::{prelude::*, std_specs::btree::btree_map_wf};

// The two big-endian halves preserve the full cache key and its hex sort order.
pub(crate) type JobKey = (usize, u128, u128);
pub(crate) type Declaration = (JobKey, usize);

#[cfg(verus_only)]
verus! {
    // Every declaration is covered by a source no larger than itself, and
    // every selected source has a witness in that very same group and key.
    spec fn correct(input: Seq<Declaration>, n: int, jobs: Map<JobKey, usize>) -> bool {
        &&& forall|i: int| #![trigger input[i]] 0 <= i < n ==> {
            &&& jobs.contains_key(input[i].0)
            &&& jobs[input[i].0] <= input[i].1
        }
        &&& forall|key: JobKey| jobs.contains_key(key) ==>
            exists|i: int| 0 <= i < n && input[i] == (key, jobs[key])
    }

    // Changes to declarations for any other group or cache key cannot affect this job.
    proof fn isolation(
        a: Seq<Declaration>, b: Seq<Declaration>, key: JobKey,
        left: Map<JobKey, usize>, right: Map<JobKey, usize>,
    )
        requires
            correct(a, a.len() as int, left),
            correct(b, b.len() as int, right),
            forall|s: usize| a.contains((key, s)) <==> b.contains((key, s)),
        ensures
            left.contains_key(key) == right.contains_key(key),
            left.contains_key(key) ==> left[key] == right[key],
    {
        if left.contains_key(key) {
            assert(a.contains((key, left[key])));
            assert(b.contains((key, left[key])));
            assert(right.contains_key(key) && right[key] <= left[key]);
        }
        if right.contains_key(key) {
            assert(b.contains((key, right[key])));
            assert(a.contains((key, right[key])));
            assert(left.contains_key(key) && left[key] <= right[key]);
        }
    }

    // Reordering or repeating declarations cannot change the result.
    proof fn order_independent(
        a: Seq<Declaration>, b: Seq<Declaration>,
        left: Map<JobKey, usize>, right: Map<JobKey, usize>,
    )
        requires
            correct(a, a.len() as int, left),
            correct(b, b.len() as int, right),
            forall|d: Declaration| a.contains(d) <==> b.contains(d),
        ensures left == right,
    {
        vstd::assert_maps_equal!(left, right, key => {
            isolation(a, b, key, left, right);
        });
    }
}

#[cfg_attr(verus_only, verus_spec(jobs =>
    ensures
        btree_map_wf(&jobs),
        correct(input@, input@.len() as int, jobs@),
))]
pub(crate) fn select(input: &[Declaration]) -> BTreeMap<JobKey, usize> {
    let mut jobs = BTreeMap::new();
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= input.len(),
            btree_map_wf(&jobs),
            correct(input@, i as int, jobs@),
        decreases input.len() - i,
    ))]
    while i < input.len() {
        let (key, source) = input[i];
        match jobs.get(&key) {
            Some(previous) if *previous <= source => {}
            _ => {
                jobs.insert(key, source);
            }
        }
        i += 1;
    }
    jobs
}
