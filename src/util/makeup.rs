use std::{collections::HashSet, fs, io::Write, iter};

use age::{Identity, Recipient};
use eyre::{Context, ContextCompat, Result, eyre};
use log::{debug, error, info};

use crate::{
    parser::recipient::RecipString,
    util::{
        pqc,
        secbuf::{AgeEnc, Decryptable},
    },
};

use super::secmap::{RencCtx, RencInstance};

impl RencInstance<'_> {
    pub fn makeup(self, ctx_agenc: &RencCtx<'_, AgeEnc>, ident: Box<dyn Identity>) -> Result<()> {
        let material = self.inner();
        info!("re-encrypting...");
        debug!("total {} host(s) need to re-encrypt", material.len());

        let mut errors = Vec::new();
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for (host, jobs) in material {
                // Identities may require interactive callbacks and need not be Send.
                // Prepare each host on this thread; workers only encrypt and write.
                let prepared = (|| -> Result<_> {
                    let recipient: Box<dyn Recipient + Send> =
                        RecipString::from(host.recip().to_owned())
                            .try_into()
                            .wrap_err_with(|| {
                                format!("Failed to parse host recipient for `{}`", host.id())
                            })?;
                    let mut destinations = HashSet::new();
                    let mut prepared = Vec::new();
                    for (secret, destination) in jobs {
                        if !destinations.insert(destination.path.clone()) {
                            continue;
                        }
                        info!("decrypt {} for {}", secret.file, host.id());
                        let plaintext = ctx_agenc
                            .inner_ref()
                            .get(secret)
                            .wrap_err("encrypted buffer not found")?
                            .decrypt(ident.as_ref())
                            .wrap_err_with(|| {
                                format!("decrypt {} for {} failed", secret.file, host.id())
                            })?;
                        prepared.push((destination.path, plaintext));
                    }
                    Ok((recipient, prepared))
                })();

                match prepared {
                    Ok((recipient, jobs)) => {
                        let host_id = host.id();
                        let worker = scope.spawn(move || -> Result<()> {
                            let mut warned_not_post_quantum = false;
                            for (destination, plaintext) in jobs {
                                let encrypted =
                                    plaintext.encrypt(iter::once(recipient.as_ref()))?;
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
                                let mut file =
                                    fs::File::create(&destination).wrap_err_with(|| {
                                        format!("create {} failed", destination.display())
                                    })?;
                                file.write_all(encrypted.ciphertext.inner_ref())
                                    .wrap_err_with(|| {
                                        format!("write {} failed", destination.display())
                                    })?;
                            }
                            Ok(())
                        });
                        workers.push((host, worker));
                    }
                    Err(err) => errors.push(err),
                }
            }
            for (host, worker) in workers {
                match worker.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => errors.push(err.wrap_err(format!("host {}", host.id()))),
                    Err(_) => errors.push(eyre!("re-encryption worker for {} panicked", host.id())),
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
}
