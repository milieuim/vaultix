//! One manager entry per source still needed by an unprepared job.

#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

use std::collections::BTreeMap;

#[cfg(verus_only)]
use vstd::{multiset::Multiset, prelude::*, std_specs::btree::btree_map_wf};

#[cfg_attr(verus_only, verus_verify)]
struct Entry<T> {
    remaining: usize,
    // None until requested. An attempted decryption holds either a value or a failure.
    attempt: Option<Option<T>>,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) struct Cache<T> {
    entries: BTreeMap<usize, Entry<T>>,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum Request<'a, T> {
    Decrypt(&'a mut Option<T>),
    Reuse(&'a T),
    Failed,
    Unscheduled,
}

#[cfg(verus_only)]
verus! {
    impl<T> Cache<T> {
        spec fn valid(&self) -> bool {
            &&& btree_map_wf(&self.entries)
            &&& forall|s: usize| #[trigger] self.entries@.contains_key(s) ==> self.entries@[s].remaining > 0
        }

        spec fn untried(&self, source: usize) -> bool {
            self.entries@.contains_key(source) && self.entries@[source].attempt is None
        }

        // Multiplicity matters when several hosts still have jobs for one source.
        spec fn outstanding(&self, jobs: Multiset<usize>) -> bool {
            forall|s: usize| #![trigger self.entries@.contains_key(s)] #![trigger jobs.count(s)] {
                &&& self.entries@.contains_key(s) <==> jobs.count(s) > 0
                &&& self.entries@.contains_key(s) ==> self.entries@[s].remaining == jobs.count(s)
            }
        }

        spec fn scheduled(&self, jobs: Seq<usize>) -> bool {
            &&& self.outstanding(jobs.to_multiset())
            &&& forall|s: usize| #[trigger] self.entries@.contains_key(s) ==> self.entries@[s].attempt is None
        }
    }
}

#[cfg_attr(verus_only, verus_verify)]
impl<T> Cache<T> {
    #[cfg_attr(verus_only, verus_spec(cache =>
        ensures cache.valid(), cache.scheduled(jobs@),
    ))]
    pub(crate) fn new(jobs: &[usize]) -> Self {
        let mut cache = Self {
            entries: BTreeMap::new(),
        };
        #[cfg(verus_only)]
        proof! {
            let empty = jobs@.take(0);
            empty.to_multiset_ensures();
            assert(empty.to_multiset() =~= Multiset::empty());
        }
        let mut i = 0;
        #[cfg_attr(verus_only, verus_spec(
            invariant
                i <= jobs.len(),
                cache.valid(),
                cache.scheduled(jobs@.take(i as int)),
            decreases jobs.len() - i,
        ))]
        while i < jobs.len() {
            let source = jobs[i];
            #[cfg(verus_only)]
            proof! {
                let prefix = jobs@.take(i as int);
                assert(jobs@.take(i + 1) =~= prefix.push(source));
                prefix.to_multiset_ensures();
                vstd::multiset::axiom_count_le_len(prefix.to_multiset(), source);
                assert(prefix.to_multiset().count(source) <= i);
            }
            match cache.entries.get_mut(&source) {
                Some(entry) => entry.remaining += 1,
                None => {
                    cache.entries.insert(
                        source,
                        Entry {
                            remaining: 1,
                            attempt: None,
                        },
                    );
                }
            }
            i += 1;
        }
        #[cfg(verus_only)]
        proof! { assert(jobs@.take(i as int) =~= jobs@); }
        cache
    }

    /// Reserve the only decryption attempt. Dropping the returned slot without
    /// filling it remembers failure. Rust excludes another request during the borrow.
    #[cfg_attr(verus_only, verus_spec(result =>
        requires old(self).valid(),
        ensures
            final(self).valid(),
            (result is Decrypt) <==> old(self).untried(source),
            !final(self).untried(source),
            forall|s: usize| #[trigger] final(self).untried(s) ==> old(self).untried(s),
            forall|jobs: Multiset<usize>| #[trigger] old(self).outstanding(jobs)
                ==> final(self).outstanding(jobs),
            ({
                let before = old(self).entries@;
                let after = final(self).entries@;
                match result {
                    Request::Unscheduled => !before.contains_key(source) && after == before,
                    Request::Failed => before.contains_key(source)
                        && before[source].attempt == Some(None) && after == before,
                    Request::Reuse(value) => before.contains_key(source)
                        && before[source].attempt == Some(Some(*value)) && after == before,
                    Request::Decrypt(slot) => {
                        &&& before.contains_key(source)
                        &&& before[source].attempt is None
                        &&& *slot is None
                        &&& after == before.insert(source, Entry {
                            remaining: before[source].remaining,
                            attempt: Some(*final(slot)),
                        })
                    }
                }
            }),
    ))]
    pub(crate) fn request(&mut self, source: usize) -> Request<'_, T> {
        let Some(entry) = self.entries.get_mut(&source) else {
            return Request::Unscheduled;
        };
        match &mut entry.attempt {
            Some(Some(value)) => Request::Reuse(value),
            Some(None) => Request::Failed,
            slot @ None => Request::Decrypt(slot.insert(None)),
        }
    }

    /// Release one scheduled job, including a job skipped after a host error.
    #[cfg_attr(verus_only, verus_spec(released =>
        requires old(self).valid(),
        ensures
            final(self).valid(),
            released == old(self).entries@.contains_key(source),
            forall|s: usize| #[trigger] final(self).untried(s) ==> old(self).untried(s),
            forall|jobs: Multiset<usize>| #[trigger] old(self).outstanding(jobs)
                ==> final(self).outstanding(jobs.remove(source)),
            ({
                let before = old(self).entries@;
                let after = final(self).entries@;
                if !released {
                    after == before
                } else if before[source].remaining == 1 {
                    after == before.remove(source)
                } else {
                    after == before.insert(source, Entry {
                        remaining: (before[source].remaining - 1) as usize,
                        attempt: before[source].attempt,
                    })
                }
            }),
    ))]
    pub(crate) fn release(&mut self, source: usize) -> bool {
        let Some(entry) = self.entries.get_mut(&source) else {
            return false;
        };
        if entry.remaining == 1 {
            self.entries.remove(&source);
        } else {
            entry.remaining -= 1;
        }
        true
    }

    #[cfg_attr(verus_only, verus_spec(empty =>
        requires self.valid(),
        ensures empty <==> self.outstanding(Multiset::empty()),
    ))]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
