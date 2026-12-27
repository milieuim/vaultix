//! Deterministic planning shared by command-line and optional Nix frontends.
//!
//! Callers supply ciphertext bytes; this module does not access the filesystem,
//! private identities, environment variables or encryption callbacks.

mod selection;

use std::collections::{BTreeMap, BTreeSet};

use eyre::{Context, Result, eyre};
use serde::{Deserialize, Serialize};

pub const PLAN_VERSION: u32 = 1;

#[derive(Debug)]
pub struct HostInput<'a> {
    pub id: &'a str,
    pub recipient: &'a str,
    pub sources: Vec<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceId(pub usize);

#[derive(Debug)]
pub struct CipherSource {
    pub path: String,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug)]
pub struct Sources {
    entries: Vec<CipherSource>,
    ids: BTreeMap<String, SourceId>,
}

impl Sources {
    /// Load each distinct declared path once, in stable order. Frontends decide
    /// how paths are resolved and which filesystem access is permitted.
    pub fn read(
        hosts: &[HostInput<'_>],
        mut read: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let paths: BTreeSet<_> = hosts.iter().flat_map(|host| &host.sources).collect();
        let mut entries = Vec::with_capacity(paths.len());
        let mut ids = BTreeMap::new();
        for path in paths {
            let ciphertext = read(path).wrap_err_with(|| format!("read source {path} failed"))?;
            ids.insert((*path).to_owned(), SourceId(entries.len()));
            entries.push(CipherSource {
                path: (*path).to_owned(),
                ciphertext,
            });
        }
        Ok(Self { entries, ids })
    }

    pub fn get(&self, id: SourceId) -> Result<&CipherSource> {
        self.entries
            .get(id.0)
            .ok_or_else(|| eyre!("unknown ciphertext source {}", id.0))
    }

    pub fn id(&self, path: &str) -> Result<SourceId> {
        self.ids
            .get(path)
            .copied()
            .ok_or_else(|| eyre!("unknown ciphertext source {path}"))
    }
}

/// Preserve the legacy cache contract: raw ciphertext followed by the raw
/// recipient string, without normalization or an additional separator.
pub fn cache_key(ciphertext: &[u8], recipient: &str) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ciphertext);
    hasher.update(recipient.as_bytes());
    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RencPlan {
    pub schema_version: u32,
    pub hosts: Vec<HostJobs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostJobs {
    pub id: String,
    pub recipient: String,
    pub jobs: Vec<RencJob>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RencJob {
    pub source: SourceId,
    pub cache_key: String,
}

impl RencPlan {
    /// Return every expected artifact, including existing caches. Executors use
    /// the complete set for cleanup, then check which jobs still need work.
    pub fn create(inputs: &[HostInput<'_>], sources: &Sources) -> Result<Self> {
        // Stable group numbers keep permutations of a profile equivalent even
        // at the verification boundary. Retain groups with no declarations.
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for input in inputs {
            groups
                .entry((input.id, input.recipient))
                .or_default()
                .extend_from_slice(&input.sources);
        }

        let mut hosts = Vec::with_capacity(groups.len());
        let mut declarations = Vec::new();
        for (group, ((id, recipient), paths)) in groups.into_iter().enumerate() {
            hosts.push(HostJobs {
                id: id.to_owned(),
                recipient: recipient.to_owned(),
                jobs: Vec::new(),
            });
            for path in paths {
                let source = sources.id(path)?;
                let hash = cache_key(&sources.get(source)?.ciphertext, recipient);
                declarations.push((job_key(group, hash), source.0));
            }
        }

        let selected = selection::select(&declarations);
        drop(declarations);
        for (key, source) in selected {
            hosts[key.0].jobs.push(RencJob {
                source: SourceId(source),
                cache_key: cache_key_hex(key),
            });
        }
        Ok(Self {
            schema_version: PLAN_VERSION,
            hosts,
        })
    }
}

// Verus models ordering on tuples of integers. Keep all 32 bytes, including
// leading zeros, so numeric tuple ordering agrees with the legacy hex order.
fn job_key(group: usize, hash: blake3::Hash) -> selection::JobKey {
    let bytes: &[u8; 32] = hash.as_bytes();
    let (words, _) = bytes.as_chunks::<16>();
    (
        group,
        u128::from_be_bytes(words[0]),
        u128::from_be_bytes(words[1]),
    )
}

fn cache_key_hex((_, high, low): selection::JobKey) -> String {
    format!("{high:032x}{low:032x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planning_is_stable_and_reads_sources_once_across_hosts_and_bindings() {
        let inputs = [
            HostInput {
                id: "beta",
                recipient: "recipient-b",
                sources: vec!["b.age", "a.age", "a.age"],
            },
            HostInput {
                id: "alpha",
                recipient: "recipient-a",
                sources: vec!["a.age"],
            },
        ];
        let mut reads = Vec::new();
        let sources = Sources::read(&inputs, |path| {
            reads.push(path.to_owned());
            Ok(path.as_bytes().to_vec())
        })
        .unwrap();
        assert_eq!(reads, ["a.age", "b.age"]);
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        assert_eq!(
            plan.hosts.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(),
            ["alpha", "beta"]
        );
        assert_eq!(plan.hosts[1].jobs.len(), 2);
        let reversed = [
            HostInput {
                id: "alpha",
                recipient: "recipient-a",
                sources: vec!["a.age"],
            },
            HostInput {
                id: "beta",
                recipient: "recipient-b",
                sources: vec!["a.age", "b.age"],
            },
        ];
        assert_eq!(plan, RencPlan::create(&reversed, &sources).unwrap());
        let mut raw = b"a.age".to_vec();
        raw.extend_from_slice(b"recipient-a");
        assert_eq!(
            plan.hosts[0].jobs[0].cache_key,
            blake3::hash(&raw).to_string()
        );
    }

    #[test]
    fn identical_ciphertext_uses_each_hosts_smallest_declared_path_in_any_order() {
        let mut inputs = [
            HostInput {
                id: "a",
                recipient: "key-a",
                sources: vec!["one.age", "two.age"],
            },
            HostInput {
                id: "b",
                recipient: "key-a",
                sources: vec!["two.age"],
            },
        ];
        let sources = Sources::read(&inputs, |_| Ok(vec![1, 2, 3])).unwrap();
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        inputs[0].sources.reverse();
        inputs.reverse();
        assert_eq!(plan, RencPlan::create(&inputs, &sources).unwrap());

        let expected_job = |path| RencJob {
            source: sources.id(path).unwrap(),
            cache_key: blake3::hash(b"\x01\x02\x03key-a").to_string(),
        };
        assert_eq!(plan.hosts[0].jobs, [expected_job("one.age")]);
        assert_eq!(plan.hosts[1].jobs, [expected_job("two.age")]);
    }

    #[test]
    fn numeric_keys_preserve_all_digest_bytes_and_hex_order() {
        let mut keys = Vec::new();
        for byte in 0..32 {
            let mut digest = [0; 32];
            digest[byte] = 0xff;
            let hash = blake3::Hash::from(digest);
            let key = job_key(7, hash);
            assert_eq!(key.0, 7);
            assert_eq!(cache_key_hex(key), hash.to_string());
            keys.push(key);
        }
        assert!(keys.windows(2).all(|pair| pair[0] > pair[1]));
    }

    #[test]
    fn fragmented_groups_keep_empty_hosts_and_legacy_job_order() {
        let mut inputs = [
            HostInput {
                id: "z",
                recipient: "r",
                sources: vec!["b", "c"],
            },
            HostInput {
                id: "a",
                recipient: "r",
                sources: vec!["b"],
            },
            HostInput {
                id: "z",
                recipient: "other",
                sources: vec![],
            },
            HostInput {
                id: "z",
                recipient: "r",
                sources: vec!["a", "a"],
            },
        ];
        let sources = Sources::read(&inputs, |path| {
            Ok(if path == "c" { vec![1] } else { vec![0] })
        })
        .unwrap();
        let expected = |path| {
            let source = sources.id(path).unwrap();
            let cache_key = cache_key(&sources.get(source).unwrap().ciphertext, "r").to_string();
            RencJob { source, cache_key }
        };
        let mut jobs = vec![expected("a"), expected("c")];
        jobs.sort_by(|a, b| a.cache_key.cmp(&b.cache_key));
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        assert_eq!(
            plan.hosts,
            [
                HostJobs {
                    id: "a".into(),
                    recipient: "r".into(),
                    jobs: vec![expected("b")]
                },
                HostJobs {
                    id: "z".into(),
                    recipient: "other".into(),
                    jobs: vec![]
                },
                HostJobs {
                    id: "z".into(),
                    recipient: "r".into(),
                    jobs
                },
            ]
        );
        inputs.reverse();
        assert_eq!(plan, RencPlan::create(&inputs, &sources).unwrap());
    }

    #[test]
    fn same_host_can_prepare_multiple_recipient_generations() {
        let inputs = [
            HostInput {
                id: "host",
                recipient: "a",
                sources: vec!["source.age"],
            },
            HostInput {
                id: "host",
                recipient: "b",
                sources: vec!["source.age"],
            },
        ];
        let sources = Sources::read(&inputs, |_| Ok(vec![1, 2, 3])).unwrap();
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        assert_eq!(plan.hosts.len(), 2);
        assert_eq!(plan.hosts[0].id, plan.hosts[1].id);
        assert_ne!(
            plan.hosts[0].jobs[0].cache_key,
            plan.hosts[1].jobs[0].cache_key
        );
    }
}
