mod plaintexts;

use plaintexts::{Cache, Request};
use std::{
    collections::BTreeMap,
    iter,
    num::NonZeroUsize,
    path::Path,
    sync::{Arc, mpsc},
    thread::{self, Scope, ScopedJoinHandle},
};

use age::{Identity, Recipient};
use eyre::{Context, Result, bail, eyre};
use lib::plan::{RencPlan, SourceId, Sources};
use log::{debug, error, info};

use crate::{
    parser::recipient::RecipString,
    util::{
        cache::{is_usable_cache_file, write_cache},
        pqc,
        secbuf::{Plain, SecBuf, decrypt_ciphertext},
    },
};

/// Plaintexts that later hosts still need. Each source is decrypted at most once, so an
/// interactive identity such as a YubiKey asks once per source, not once per host.
struct Plaintexts<'a> {
    sources: &'a Sources,
    identity: &'a dyn Identity,
    cache: Cache<Arc<SecBuf<Plain>>>,
}

impl Plaintexts<'_> {
    fn get(&mut self, source: SourceId, host: &str) -> Result<Arc<SecBuf<Plain>>> {
        let source_data = self.sources.get(source)?;
        let path = &source_data.path;
        let slot = match self.cache.request(source.0) {
            Request::Reuse(plaintext) => {
                info!("reuse {path} for {host}");
                return Ok(Arc::clone(plaintext));
            }
            Request::Failed => {
                bail!("skip {host}: {path} could not be decrypted, see the error above")
            }
            Request::Unscheduled => bail!("no pending job for {path} on {host}"),
            Request::Decrypt(slot) => slot,
        };
        info!("decrypt {path} for {host}");
        // On error the reservation stays empty, so later hosts see Failed.
        let plaintext = Arc::new(
            decrypt_ciphertext(&source_data.ciphertext, self.identity)
                .wrap_err_with(|| format!("decrypt {path} for {host} failed"))?,
        );
        *slot = Some(Arc::clone(&plaintext));
        Ok(plaintext)
    }
}

pub fn makeup(
    plan: RencPlan,
    sources: &Sources,
    cache: &Path,
    ident: Box<dyn Identity>,
) -> Result<()> {
    let workers = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    makeup_with_workers(plan, sources, cache, ident, workers)
}

fn join_worker(
    errors: &mut Vec<eyre::Report>,
    (host, worker): (String, ScopedJoinHandle<'_, Result<()>>),
) {
    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => errors.push(err.wrap_err(format!("host {host}"))),
        Err(_) => errors.push(eyre!("re-encryption worker for {host} panicked")),
    }
}

/// At most `max` running workers. A new worker waits for the first one to finish,
/// not for the oldest one, so one large host does not leave the other CPUs idle.
struct Workers<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    max: usize,
    next: usize,
    running: BTreeMap<usize, (String, ScopedJoinHandle<'scope, Result<()>>)>,
    finished: (mpsc::Sender<usize>, mpsc::Receiver<usize>),
}

/// Reports the end of a worker, also when it panics.
struct Finished(mpsc::Sender<usize>, usize);

impl Drop for Finished {
    fn drop(&mut self) {
        // `Workers` holds the receiver until it has joined every worker.
        let _ = self.0.send(self.1);
    }
}

impl<'scope, 'env> Workers<'scope, 'env> {
    fn new(scope: &'scope Scope<'scope, 'env>, max: usize) -> Self {
        Self {
            scope,
            max,
            next: 0,
            running: BTreeMap::new(),
            finished: mpsc::channel(),
        }
    }

    /// Returns when fewer than `max` workers are running.
    fn wait_for_slot(&mut self, errors: &mut Vec<eyre::Report>) {
        if self.running.len() >= self.max {
            let id = self.finished.1.recv().expect("`Workers` holds a sender");
            let worker = self.running.remove(&id).expect("each worker finishes once");
            join_worker(errors, worker);
        }
    }

    fn spawn(&mut self, host: String, work: impl FnOnce() -> Result<()> + Send + 'scope) {
        let finished = Finished(self.finished.0.clone(), self.next);
        let worker = self.scope.spawn(move || {
            let _finished = finished;
            work()
        });
        self.running.insert(self.next, (host, worker));
        self.next += 1;
    }

    fn join(self, errors: &mut Vec<eyre::Report>) {
        for worker in self.running.into_values() {
            join_worker(errors, worker);
        }
    }
}

/// Each worker holds an encrypted copy of a secret, so the number of running workers,
/// not the number of hosts, sets the peak memory.
fn makeup_with_workers(
    plan: RencPlan,
    sources: &Sources,
    cache: &Path,
    ident: Box<dyn Identity>,
    max_workers: usize,
) -> Result<()> {
    info!("re-encrypting...");
    debug!("total {} host(s) in plan", plan.hosts.len());

    // Find the missing caches first, so that each plaintext can be dropped after its last use.
    let mut hosts = Vec::new();
    for host in plan.hosts {
        let directory = cache.join(&host.id);
        let mut missing = Vec::new();
        for job in &host.jobs {
            let destination = directory.join(&job.cache_key);
            if !is_usable_cache_file(&destination)? {
                missing.push((destination, job.source));
            }
        }
        if !missing.is_empty() {
            hosts.push((host, missing));
        }
    }
    let jobs: Vec<_> = hosts
        .iter()
        .flat_map(|(_, missing)| missing.iter().map(|(_, source)| source.0))
        .collect();
    let mut plaintexts = Plaintexts {
        sources,
        identity: ident.as_ref(),
        cache: Cache::new(&jobs),
    };
    drop(jobs);

    let mut errors = Vec::new();
    thread::scope(|scope| -> Result<()> {
        let mut workers = Workers::new(scope, max_workers);
        for (host, missing) in hosts {
            workers.wait_for_slot(&mut errors);
            // Identities may require interactive callbacks and need not be Send.
            // Prepare each host on this thread; workers only encrypt and write.
            let prepared = (|| -> Result<_> {
                let recipient: Box<dyn Recipient + Send> =
                    RecipString::from(host.recipient.clone())
                        .try_into()
                        .wrap_err_with(|| {
                            format!("Failed to parse host recipient for `{}`", host.id)
                        })?;
                let mut prepared = Vec::new();
                for (destination, source) in &missing {
                    prepared.push((destination.clone(), plaintexts.get(*source, &host.id)?));
                }
                Ok((recipient, prepared))
            })();
            // Even a recipient error or an early decryption failure consumes
            // all this host's jobs. Workers retain their own Arc references.
            for (_, source) in missing {
                if !plaintexts.cache.release(source.0) {
                    workers.join(&mut errors);
                    bail!("unexpected release of source {} on {}", source.0, host.id);
                }
            }

            match prepared {
                Ok((recipient, jobs)) => {
                    let host_id = host.id.clone();
                    workers.spawn(host.id, move || {
                        let mut warned_not_post_quantum = false;
                        for (destination, plaintext) in jobs {
                            let encrypted = plaintext.encrypt(iter::once(recipient.as_ref()))?;
                            drop(plaintext);
                            if !encrypted.post_quantum && !warned_not_post_quantum {
                                warned_not_post_quantum = true;
                                pqc::warn_not_post_quantum(format_args!(
                                    "The cache of host `{host_id}`"
                                ));
                            }
                            write_cache(&destination, encrypted.ciphertext.inner_ref())
                                .wrap_err_with(|| {
                                    format!("write {} failed", destination.display())
                                })?;
                        }
                        Ok(())
                    });
                }
                Err(err) => errors.push(err),
            }
        }
        workers.join(&mut errors);
        if !plaintexts.cache.is_empty() {
            bail!("unreleased source after preparing all hosts");
        }
        Ok(())
    })?;

    for err in &errors {
        error!("{err:#}");
    }
    if errors.is_empty() {
        info!("finished");
        Ok(())
    } else {
        Err(eyre!("{} host(s) failed to re-encrypt", errors.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age_core::format::{FileKey, Stanza};
    use lib::plan::HostInput;
    use std::{
        cell::Cell,
        fs,
        path::PathBuf,
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    #[test]
    fn last_release_drops_only_the_managers_reference() {
        let mut cache = Cache::new(&[3, 7, 3]);
        let Request::Decrypt(slot) = cache.request(3) else {
            panic!("first request must reserve the slot");
        };
        let plaintext = Arc::new(SecBuf::<Plain>::new(b"shared".to_vec()));
        let weak = Arc::downgrade(&plaintext);
        *slot = Some(plaintext);
        assert!(cache.release(3));
        assert!(cache.release(7)); // skipped before decryption
        assert!(!cache.is_empty());
        let Request::Reuse(cached) = cache.request(3) else {
            panic!("second request must reuse the first decryption");
        };
        let worker = Arc::clone(cached);
        assert!(cache.release(3));
        assert!(cache.is_empty());
        assert_eq!(weak.strong_count(), 1);
        assert_eq!(worker.inner_ref(), b"shared");
        drop(worker);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn cache_never_reopens_failed_or_retired_sources() {
        let mut cache = Cache::<()>::new(&[1, 1, 2]);
        assert!(matches!(cache.request(1), Request::Decrypt(_)));
        // An error returns without writing to the reserved slot.
        assert!(cache.release(1));
        assert!(matches!(cache.request(1), Request::Failed));
        assert!(cache.release(1));
        assert!(!cache.release(1));
        assert!(matches!(cache.request(1), Request::Unscheduled));
        assert!(!cache.release(usize::MAX));
        assert!(matches!(cache.request(2), Request::Decrypt(_)));
        assert!(cache.release(2));
        assert!(cache.is_empty());
    }

    #[test]
    fn a_finished_worker_frees_its_slot_while_an_older_one_runs() {
        let (release, released) = mpsc::channel::<()>();
        let mut errors = Vec::new();
        thread::scope(|scope| {
            let mut workers = Workers::new(scope, 2);
            workers.spawn("slow".into(), move || {
                // Fails instead of hanging if `wait_for_slot` waits for this worker.
                released
                    .recv_timeout(Duration::from_secs(10))
                    .wrap_err("not released")
            });
            workers.spawn("fast".into(), || Ok(()));
            workers.wait_for_slot(&mut errors);
            let running = workers.running.values().map(|(host, _)| host.as_str());
            assert_eq!(running.collect::<Vec<_>>(), ["slow"]);
            workers.spawn("next".into(), || Ok(()));
            release.send(()).unwrap();
            workers.join(&mut errors);
        });
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn a_panicking_worker_frees_its_slot() {
        let mut errors = Vec::new();
        thread::scope(|scope| {
            let mut workers = Workers::new(scope, 1);
            workers.spawn("panics".into(), || panic!("worker panicked"));
            workers.wait_for_slot(&mut errors);
            workers.spawn("next".into(), || Ok(()));
            workers.join(&mut errors);
        });
        let errors = errors.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(errors, ["re-encryption worker for panics panicked"]);
    }

    /// Counts how often age asks the identity to decrypt a file.
    struct Counting {
        inner: age::pq::Identity,
        calls: Rc<Cell<usize>>,
    }

    impl Identity for Counting {
        fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
            self.inner.unwrap_stanza(stanza)
        }

        fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
            self.calls.set(self.calls.get() + 1);
            self.inner.unwrap_stanzas(stanzas)
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "vaultix-makeup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn encrypt(plaintext: &[u8], recipient: &age::pq::Recipient) -> Vec<u8> {
        SecBuf::<Plain>::new(plaintext.to_vec())
            .encrypt(iter::once(recipient as &(dyn Recipient + Send)))
            .unwrap()
            .ciphertext
            .into_ciphertext()
    }

    fn decrypt(path: &Path, identity: &age::pq::Identity) -> Vec<u8> {
        decrypt_ciphertext(&fs::read(path).unwrap(), identity)
            .unwrap()
            .inner_ref()
            .to_vec()
    }

    /// Runs `makeup` for hosts `a` and `b` with the given sources, and returns the result,
    /// the number of decryptions, the cache directory and the host identities.
    fn run(
        files: &[(&'static str, Vec<u8>)],
        a: Vec<&'static str>,
        b: Vec<&'static str>,
        admin: age::pq::Identity,
        max_workers: usize,
    ) -> (Result<()>, usize, TempDir, [age::pq::Identity; 2]) {
        let hosts = [age::pq::Identity::generate(), age::pq::Identity::generate()];
        let recipients = hosts
            .iter()
            .map(|host| host.to_public().to_string())
            .collect::<Vec<_>>();
        let inputs = [
            HostInput {
                id: "a",
                recipient: &recipients[0],
                sources: a,
            },
            HostInput {
                id: "b",
                recipient: &recipients[1],
                sources: b,
            },
        ];
        let sources = Sources::read(&inputs, |path| {
            Ok(files
                .iter()
                .find(|(name, _)| *name == path)
                .unwrap()
                .1
                .clone())
        })
        .unwrap();
        let plan = RencPlan::create(&inputs, &sources).unwrap();
        let calls = Rc::new(Cell::new(0));
        let cache = TempDir::new();
        let result = makeup_with_workers(
            plan,
            &sources,
            &cache.0,
            Box::new(Counting {
                inner: admin,
                calls: Rc::clone(&calls),
            }),
            max_workers,
        );
        (result, calls.get(), cache, hosts)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn shared_source_is_decrypted_once_for_all_hosts() {
        // With one worker, the second host waits for the first one to finish.
        for max_workers in [1, 4] {
            let admin = age::pq::Identity::generate();
            let files = [
                ("shared.age", encrypt(b"shared", &admin.to_public())),
                ("private.age", encrypt(b"private", &admin.to_public())),
            ];
            let (result, calls, cache, hosts) = run(
                &files,
                vec!["shared.age", "private.age"],
                vec!["shared.age"],
                admin,
                max_workers,
            );
            result.unwrap();
            assert_eq!(calls, 2, "each source must be decrypted once");

            let read = |host: &str, identity: &age::pq::Identity| {
                let mut values = fs::read_dir(cache.0.join(host))
                    .unwrap()
                    .map(|entry| decrypt(&entry.unwrap().path(), identity))
                    .collect::<Vec<_>>();
                values.sort();
                values
            };
            assert_eq!(
                read("a", &hosts[0]),
                [b"private".to_vec(), b"shared".to_vec()]
            );
            assert_eq!(read("b", &hosts[1]), [b"shared".to_vec()]);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn skipped_jobs_are_released_without_poisoning_later_hosts() {
        let admin = age::pq::Identity::generate();
        let other = age::pq::Identity::generate();
        let host = age::pq::Identity::generate();
        let recipient = host.to_public().to_string();
        let inputs = [
            HostInput {
                id: "a",
                recipient: "invalid",
                sources: vec!["unused"],
            },
            HostInput {
                id: "b",
                recipient: &recipient,
                sources: vec!["foreign", "shared"],
            },
            HostInput {
                id: "c",
                recipient: &recipient,
                sources: vec!["shared"],
            },
        ];
        let sources = Sources::read(&inputs, |path| {
            let key = if path == "foreign" { &other } else { &admin };
            Ok(encrypt(path.as_bytes(), &key.to_public()))
        })
        .unwrap();
        let mut plan = RencPlan::create(&inputs, &sources).unwrap();
        // Force failure before b requests shared, independent of random ciphertext order.
        plan.hosts[1].jobs.sort_by_key(|job| job.source);
        let cache = TempDir::new();
        let artifact = cache.0.join("c").join(&plan.hosts[2].jobs[0].cache_key);
        let calls = Rc::new(Cell::new(0));
        let error = makeup_with_workers(
            plan,
            &sources,
            &cache.0,
            Box::new(Counting {
                inner: admin,
                calls: calls.clone(),
            }),
            2,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "2 host(s) failed to re-encrypt");
        assert_eq!(calls.get(), 2);
        assert!(!cache.0.join("a").exists());
        assert!(!cache.0.join("b").exists());
        assert_eq!(decrypt(&artifact, &host), b"shared");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn failed_source_is_not_decrypted_again_for_later_hosts() {
        for max_workers in [1, 4] {
            let admin = age::pq::Identity::generate();
            let other = age::pq::Identity::generate();
            let files = [("foreign.age", encrypt(b"foreign", &other.to_public()))];
            let (result, calls, cache, _) = run(
                &files,
                vec!["foreign.age"],
                vec!["foreign.age"],
                admin,
                max_workers,
            );
            let error = result.unwrap_err().to_string();
            assert_eq!(error, "2 host(s) failed to re-encrypt");
            assert_eq!(calls, 1, "a failed source must not be decrypted again");
            assert!(!cache.0.join("a").exists() && !cache.0.join("b").exists());
        }
    }
}
