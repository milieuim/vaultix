use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    iter,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use age::{Identity, Recipient};
use eyre::{Context, ContextCompat, Result, eyre};
use log::{debug, error, info};

use crate::{
    parser::recipient::RecipString,
    profile,
    util::{
        pqc,
        secbuf::{Decryptable, Plain, SecBuf},
    },
};

use super::{
    secbuf::AgeEnc,
    secmap::{RencCtx, RencInstance},
};

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

struct StagedCacheFile {
    target: PathBuf,
    temporary: PathBuf,
    file: Option<std::fs::File>,
    committed: bool,
}

impl StagedCacheFile {
    fn create(target: PathBuf, contents: &[u8]) -> Result<Self> {
        let parent = target
            .parent()
            .wrap_err_with(|| eyre!("cache file path has no parent: {}", target.display()))?;

        fs::create_dir_all(parent).wrap_err_with(|| eyre!("create host cache dir failed"))?;

        // Preserve the permissions of an existing regular cache file.
        let existing_permissions = match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.file_type().is_file() => Some(metadata.permissions()),
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(e).wrap_err_with(|| {
                    eyre!("inspect existing cache file failed: {}", target.display())
                });
            }
        };

        // Create a unique temporary file in the target directory.
        let (temporary, file) = loop {
            let id = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let temporary = parent.join(format!(".vaultix-{}-{id}.tmp", std::process::id()));

            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => break (temporary, file),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).wrap_err_with(|| {
                        eyre!(
                            "create temporary cache file for {} failed",
                            target.display()
                        )
                    });
                }
            }
        };

        let mut staged = Self {
            target: target.clone(),
            temporary,
            file: Some(file),
            committed: false,
        };

        staged
            .file
            .as_mut()
            .expect("temporary file is open")
            .write_all(contents)
            .wrap_err_with(|| {
                eyre!("write temporary cache file for {} failed", target.display())
            })?;

        if let Some(permissions) = existing_permissions {
            staged
                .file
                .as_ref()
                .expect("temporary file is open")
                .set_permissions(permissions)
                .wrap_err_with(|| {
                    eyre!(
                        "preserve cache file permissions for {} failed",
                        target.display()
                    )
                })?;
        }

        // Close the file before it is renamed.
        staged.file.take();

        Ok(staged)
    }

    fn commit(mut self) -> Result<()> {
        self.file.take();

        fs::rename(&self.temporary, &self.target)
            .wrap_err_with(|| eyre!("replace cache file failed: {}", self.target.display()))?;

        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedCacheFile {
    fn drop(&mut self) {
        // Close the handle before attempting cleanup.
        self.file.take();

        if !self.committed {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

impl<'a> RencInstance<'a> {
    pub fn makeup(self, ctx_agenc: &RencCtx<'a, AgeEnc>, ident: Box<dyn Identity>) -> Result<()> {
        let key: Rc<dyn Identity> = Rc::from(ident);

        let material = &self.inner().into_read_only();

        info!("re-ecrypting...");

        let results: Arc<Mutex<Vec<Result<()>>>> = Arc::new(Mutex::new(Vec::new()));

        debug!(
            "total {} host(s) need to re-encrypt",
            material.keys().count()
        );

        std::thread::scope(|scope| {
            for (h, v) in material.iter() {
                // Prepare: decrypt all required secrets for this host.
                let mut sec_plain_map: HashMap<&profile::Secret, SecBuf<Plain>> = HashMap::new();

                let total = v.len();

                let plaintexts = v
                    .iter()
                    .enumerate()
                    .map(|(i, (k, inrepo_path))| -> Result<_> {
                        let kind = if sec_plain_map.contains_key(k) {
                            "reuse"
                        } else {
                            "decrypt"
                        };

                        info!("[{}/{}] {} {} for {}", i + 1, total, kind, k.file, h.id());

                        let plain = if let Some(plain) = sec_plain_map.get(k) {
                            plain.clone()
                        } else {
                            let plain = ctx_agenc
                                .inner_ref()
                                .get(k)
                                .wrap_err_with(|| eyre!("encrypted buf not found"))?
                                .decrypt(key.as_ref())
                                .wrap_err_with(|| eyre!("decrypt secret {} failed", k.file))?;

                            sec_plain_map.insert(*k, plain.clone());
                            plain
                        };

                        Ok((inrepo_path.path.clone(), plain))
                    })
                    .collect::<Result<Vec<_>>>();

                let plaintexts = match plaintexts {
                    Ok(plaintexts) => plaintexts,
                    Err(e) => {
                        let e = e.wrap_err(format!("prepare secrets for host `{}` failed", h.id()));

                        results
                            .lock()
                            .expect("result collection poisoned")
                            .push(Err(e));
                        continue;
                    }
                };

                debug!("rencrypting for [{}]", h.id());

                let recip: Box<dyn Recipient + Send> = match RecipString::from(h.recip().to_owned())
                    .try_into()
                {
                    Ok(recipient) => recipient,
                    Err(error) => {
                        let error = error
                            .wrap_err(format!("Failed to parse host recipient for `{}`", h.id()));

                        results
                            .lock()
                            .expect("result collection poisoned")
                            .push(Err(error));
                        continue;
                    }
                };

                let host_id = h.id().to_owned();
                let results = Arc::clone(&results);

                scope.spawn(move || {
                    let result = (|| -> Result<()> {
                        // Stage: encrypt all outputs and write them to temporary files.
                        let mut warned_not_post_quantum = false;
                        let mut staged_outputs = Vec::with_capacity(plaintexts.len());

                        for (target, plain) in plaintexts {
                            let encrypted = plain
                                .encrypt(iter::once(recip.as_ref()))
                                .wrap_err_with(|| {
                                    eyre!("encrypt failed for {}", target.display())
                                })?;

                            if !encrypted.post_quantum && !warned_not_post_quantum {
                                warned_not_post_quantum = true;
                                pqc::warn_not_post_quantum(format_args!(
                                    "The cache of host `{}`",
                                    host_id
                                ));
                            }

                            let ciphertext = encrypted.ciphertext.inner();

                            staged_outputs.push(StagedCacheFile::create(target, &ciphertext)?);
                        }

                        // Commit: atomically replace the final cache files.
                        for staged in staged_outputs {
                            staged.commit()?;
                        }

                        Ok(())
                    })();

                    results
                        .lock()
                        .expect("result collection poisoned")
                        .push(result);
                });
            }
        });

        info!("finished");

        let last_results = results.lock().expect("result collection poisoned");

        let errs: Vec<_> = last_results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .collect();

        for e in &errs {
            error!("{e:#}");
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(eyre!("{} host(s) failed to re-encrypt", errs.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            loop {
                let path = std::env::temp_dir().join(format!(
                    "vaultix-makeup-test-{}-{}",
                    std::process::id(),
                    NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed),
                ));

                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create test directory failed: {e}"),
                }
            }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn staged_cache_file_does_not_replace_target_before_commit() {
        let dir = TestDir::new();
        let target = dir.0.join("cache");

        fs::write(&target, b"old cache").unwrap();

        let staged = StagedCacheFile::create(target.clone(), b"new cache").unwrap();
        let temporary = staged.temporary.clone();

        assert_eq!(fs::read(&target).unwrap(), b"old cache");
        assert!(temporary.is_file());

        drop(staged);

        assert_eq!(fs::read(&target).unwrap(), b"old cache");
        assert!(!temporary.exists());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn staged_cache_file_commit_replaces_target() {
        let dir = TestDir::new();
        let target = dir.0.join("cache");

        fs::write(&target, b"old cache").unwrap();

        let staged = StagedCacheFile::create(target.clone(), b"new cache").unwrap();
        let temporary = staged.temporary.clone();

        staged.commit().unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new cache");
        assert!(!temporary.exists());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn staged_cache_file_cleans_up_after_failed_commit() {
        let dir = TestDir::new();
        let target = dir.0.join("target-directory");

        fs::create_dir(&target).unwrap();

        let staged = StagedCacheFile::create(target.clone(), b"new cache").unwrap();
        let temporary = staged.temporary.clone();

        assert!(staged.commit().is_err());

        assert!(target.is_dir());
        assert!(!temporary.exists());
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn staged_cache_file_preserves_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let target = dir.0.join("cache");

        fs::write(&target, b"old cache").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        StagedCacheFile::create(target.clone(), b"new cache")
            .unwrap()
            .commit()
            .unwrap();

        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }
}
