use std::{fs, io::Write, iter, path::Path};

use age::{Identity, Recipient};
use eyre::{Context, ContextCompat, Result, eyre};
use lib::plan::{RencPlan, Sources};
use log::{debug, error, info};

use crate::{
    parser::recipient::RecipString,
    util::{pqc, secbuf::decrypt_ciphertext},
};

pub fn makeup(
    plan: RencPlan,
    sources: &Sources,
    cache: &Path,
    ident: Box<dyn Identity>,
) -> Result<()> {
    info!("re-encrypting...");
    debug!("total {} host(s) in plan", plan.hosts.len());

    let mut errors = Vec::new();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for host in plan.hosts {
            // Identities may require interactive callbacks and need not be Send.
            // Prepare each host on this thread; workers only encrypt and write.
            let prepared = (|| -> Result<_> {
                let directory = cache.join(&host.id);
                let missing = host
                    .jobs
                    .iter()
                    .filter(|job| !directory.join(&job.cache_key).exists())
                    .collect::<Vec<_>>();
                if missing.is_empty() {
                    return Ok(None);
                }
                let recipient: Box<dyn Recipient + Send> =
                    RecipString::from(host.recipient.clone())
                        .try_into()
                        .wrap_err_with(|| {
                            format!("Failed to parse host recipient for `{}`", host.id)
                        })?;
                let mut prepared = Vec::new();
                for job in missing {
                    let source = sources.get(job.source)?;
                    info!("decrypt {} for {}", source.path, host.id);
                    let plaintext = decrypt_ciphertext(&source.ciphertext, ident.as_ref())
                        .wrap_err_with(|| {
                            format!("decrypt {} for {} failed", source.path, host.id)
                        })?;
                    prepared.push((directory.join(&job.cache_key), plaintext));
                }
                Ok(Some((recipient, prepared)))
            })();

            match prepared {
                Ok(Some((recipient, jobs))) => {
                    let host_id = host.id.clone();
                    let worker = scope.spawn(move || -> Result<()> {
                        let mut warned_not_post_quantum = false;
                        for (destination, plaintext) in jobs {
                            let encrypted = plaintext.encrypt(iter::once(recipient.as_ref()))?;
                            if !encrypted.post_quantum && !warned_not_post_quantum {
                                warned_not_post_quantum = true;
                                pqc::warn_not_post_quantum(format_args!(
                                    "The cache of host `{host_id}`"
                                ));
                            }
                            let parent =
                                destination.parent().wrap_err("cache file has no parent")?;
                            fs::create_dir_all(parent)
                                .wrap_err("create host cache directory failed")?;
                            let mut file = fs::File::create(&destination).wrap_err_with(|| {
                                format!("create {} failed", destination.display())
                            })?;
                            file.write_all(encrypted.ciphertext.inner_ref())
                                .wrap_err_with(|| {
                                    format!("write {} failed", destination.display())
                                })?;
                        }
                        Ok(())
                    });
                    workers.push((host.id, worker));
                }
                Ok(None) => {}
                Err(err) => errors.push(err),
            }
        }
        for (host, worker) in workers {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => errors.push(err.wrap_err(format!("host {host}"))),
                Err(_) => errors.push(eyre!("re-encryption worker for {host} panicked")),
            }
        }
    });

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
