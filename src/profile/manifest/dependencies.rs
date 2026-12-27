//! Exact value dependencies of one deployment phase, shared by planning and validation.

#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

use std::collections::HashSet;

#[cfg(verus_only)]
use vstd::{prelude::*, std_specs::hash::hash_set_inv};

#[cfg(verus_only)]
verus! {
    // Binding identity is string content, regardless of the storage of the string
    // or the ciphertext that a binding happens to use.
    spec fn referenced(ids: Seq<&str>, n: int, id: Seq<char>) -> bool {
        exists|i: int| 0 <= i < n && #[trigger] ids[i]@ == id
    }

    spec fn exact(ids: Seq<&str>, n: int, set: &HashSet<String>) -> bool {
        &&& forall|i: int| 0 <= i < n ==> set.deep_view().contains(#[trigger] ids[i]@)
        &&& forall|id: Seq<char>| #[trigger] set.deep_view().contains(id) ==> referenced(ids, n, id)
    }

    spec fn covered(ids: Seq<&str>, n: int, available: Seq<&str>) -> bool {
        forall|i: int| 0 <= i < n ==> referenced(available, available.len() as int, #[trigger] ids[i]@)
    }

    spec fn first_gap(ids: Seq<&str>, available: Seq<&str>, i: usize) -> bool {
        &&& i < ids.len()
        &&& covered(ids, i as int, available)
        &&& !referenced(available, available.len() as int, ids[i as int]@)
    }
}

// Connect a borrowed lookup to the set of string contents used in the proofs.
#[cfg_attr(verus_only, verus_spec(found =>
    requires hash_set_inv(set),
    ensures found == set.deep_view().contains(id@),
))]
fn contains(set: &HashSet<String>, id: &str) -> bool {
    set.contains(id)
}

#[cfg_attr(verus_only, verus_spec(set =>
    ensures
        hash_set_inv(&set),
        exact(ids@, ids@.len() as int, &set),
))]
pub(crate) fn unique(ids: &[&str]) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= ids.len(),
            hash_set_inv(&set),
            exact(ids@, i as int, &set),
        decreases ids.len() - i,
    ))]
    while i < ids.len() {
        let id = ids[i];
        #[cfg(verus_only)]
        proof! { reveal(vstd::laws_eq::obeys_deep_eq); }
        if !contains(&set, id) {
            set.insert(id.to_owned());
        }
        i += 1;
    }
    set
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures match result {
        Some(i) => first_gap(ids@, available@, i),
        None => covered(ids@, ids@.len() as int, available@),
    },
))]
fn first_missing(ids: &[&str], available: &[&str]) -> Option<usize> {
    let set = unique(available);
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= ids.len(),
            hash_set_inv(&set),
            exact(available@, available@.len() as int, &set),
            covered(ids@, i as int, available@),
        decreases ids.len() - i,
    ))]
    while i < ids.len() {
        if !contains(&set, ids[i]) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg_attr(verus_only, verus_verify)]
#[derive(Debug)]
pub(crate) enum Mismatch {
    Missing(usize),
    Unreferenced(usize),
}

/// Report the first missing task reference before any unreferenced manifest value.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result.is_ok() <==> (
            covered(references@, references@.len() as int, values@)
            && covered(values@, values@.len() as int, references@)
        ),
        match result {
            Err(Mismatch::Missing(i)) => first_gap(references@, values@, i),
            Err(Mismatch::Unreferenced(i)) =>
                covered(references@, references@.len() as int, values@)
                && first_gap(values@, references@, i),
            Ok(()) => true,
        },
))]
pub(crate) fn validate(references: &[&str], values: &[&str]) -> Result<(), Mismatch> {
    if let Some(i) = first_missing(references, values) {
        return Err(Mismatch::Missing(i));
    }
    if let Some(i) = first_missing(values, references) {
        return Err(Mismatch::Unreferenced(i));
    }
    Ok(())
}
