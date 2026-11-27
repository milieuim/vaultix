//! Deterministic planning shared by command-line and optional Nix frontends.
//!
//! Callers supply ciphertext bytes; this module does not access the filesystem,
//! private identities, environment variables or encryption callbacks.

use std::collections::{BTreeMap, BTreeSet};

use eyre::{Context, Result, bail, eyre};
use serde::{Deserialize, Serialize};

pub const PLAN_VERSION: u32 = 1;

#[derive(Debug)]
pub struct HostInput<'a> {
    pub id: &'a str,
    pub recipient: &'a str,
    pub sources: Vec<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
        let mut hosts = BTreeMap::<&str, (&str, BTreeMap<String, SourceId>)>::new();
        for input in inputs {
            let (recipient, jobs) = hosts
                .entry(input.id)
                .or_insert((input.recipient, BTreeMap::new()));
            if *recipient != input.recipient {
                bail!("host {} has conflicting recipients", input.id);
            }
            for path in &input.sources {
                let source = sources.id(path)?;
                let key = cache_key(&sources.get(source)?.ciphertext, recipient).to_string();
                jobs.entry(key).or_insert(source);
            }
        }
        Ok(Self {
            schema_version: PLAN_VERSION,
            hosts: hosts
                .into_iter()
                .map(|(id, (recipient, jobs))| HostJobs {
                    id: id.to_owned(),
                    recipient: recipient.to_owned(),
                    jobs: jobs
                        .into_iter()
                        .map(|(cache_key, source)| RencJob { source, cache_key })
                        .collect(),
                })
                .collect(),
        })
    }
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
    fn identical_ciphertext_paths_share_one_artifact_but_recipients_do_not() {
        let inputs = [
            HostInput {
                id: "a",
                recipient: "key-a",
                sources: vec!["one.age", "two.age"],
            },
            HostInput {
                id: "b",
                recipient: "key-b",
                sources: vec!["one.age"],
            },
        ];
        let sources = Sources::read(&inputs, |_| Ok(vec![1, 2, 3])).unwrap();
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        assert_eq!(plan.hosts[0].jobs.len(), 1);
        assert_ne!(
            plan.hosts[0].jobs[0].cache_key,
            plan.hosts[1].jobs[0].cache_key
        );
    }

    #[test]
    fn conflicting_host_recipients_are_rejected() {
        let inputs = [
            HostInput {
                id: "host",
                recipient: "a",
                sources: vec![],
            },
            HostInput {
                id: "host",
                recipient: "b",
                sources: vec![],
            },
        ];
        let sources = Sources::read(&inputs, |_| unreachable!()).unwrap();
        assert!(
            RencPlan::create(&inputs, &sources)
                .unwrap_err()
                .to_string()
                .contains("conflicting recipients")
        );
    }
}
