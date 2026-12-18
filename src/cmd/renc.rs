use crate::{
    parser::identity::{ParsedIdentity, RawIdentity},
    profile::Profile,
    util::makeup,
};
use eyre::{Context, Result, bail};
use lib::plan::{HostInput, RencPlan, Sources};
use log::debug;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

pub struct CompleteProfile<'a>(pub Vec<&'a Profile>);

impl<'a> FromIterator<&'a Profile> for CompleteProfile<'a> {
    fn from_iter<T: IntoIterator<Item = &'a Profile>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<'a> CompleteProfile<'a> {
    pub fn inner_ref(&self) -> &Vec<&Profile> {
        &self.0
    }

    pub fn renc(self, flake_root: PathBuf, identity: String, cache_path: PathBuf) -> Result<()> {
        if !flake_root.join("flake.nix").is_file() {
            bail!("`flake.nix` not found here, make sure run in flake toplevel.");
        }

        let inputs = self
            .0
            .iter()
            .map(|profile| HostInput {
                id: &profile.settings.host_identifier,
                recipient: &profile.settings.host_pubkey,
                sources: profile
                    .secrets
                    .values()
                    .map(|secret| secret.file.as_str())
                    .collect(),
            })
            .collect::<Vec<_>>();
        let sources = Sources::read(&inputs, |path| Ok(fs::read(path)?))?;
        let plan = RencPlan::create(&inputs, &sources)?;
        clean_outdated(&plan, &cache_path)?;

        let ParsedIdentity { identity, .. } = RawIdentity::from(identity).try_into()?;
        makeup::makeup(plan, &sources, &cache_path, identity)
    }
}

fn clean_outdated(plan: &RencPlan, cache: &Path) -> Result<()> {
    let mut expected_by_host = BTreeMap::<&str, HashSet<&str>>::new();
    for host in &plan.hosts {
        expected_by_host
            .entry(&host.id)
            .or_default()
            .extend(host.jobs.iter().map(|job| job.cache_key.as_str()));
    }
    for (host, expected) in expected_by_host {
        if expected.is_empty() {
            continue;
        }
        let directory = cache.join(host);
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).wrap_err_with(|| format!("read {} failed", directory.display()));
            }
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() && !expected.contains(entry.file_name().to_string_lossy().as_ref()) {
                debug!("cleaning old: {}", path.display());
                fs::remove_file(&path)
                    .wrap_err_with(|| format!("remove {} failed", path.display()))?;
            }
        }
    }
    Ok(())
}
