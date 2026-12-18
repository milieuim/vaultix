use eyre::{Context, Result, bail};
use lib::plan::PLAN_VERSION;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::{CachedSecret, Profile};

/// A deployment-only profile: secret.file refers to the host ciphertext, never
/// the administrator ciphertext. The version makes that interpretation explicit.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentManifest {
    pub schema_version: u32,
    pub profile: Profile,
}

impl DeploymentManifest {
    pub fn prepare(profile: &Profile) -> Result<Self> {
        let mut prepared = profile.clone();
        for binding in profile.cached_secrets()? {
            prepared
                .secrets
                .get_mut(binding.binding)
                .expect("existing binding")
                .file = binding.ciphertext.to_string_lossy().into_owned();
        }
        let manifest = Self {
            schema_version: PLAN_VERSION,
            profile: prepared,
        };
        manifest.check()?;
        Ok(manifest)
    }

    pub fn bindings(&self) -> Vec<CachedSecret<'_>> {
        let mut bindings = self
            .profile
            .secrets
            .iter()
            .map(|(binding, secret)| CachedSecret {
                binding,
                secret,
                ciphertext: PathBuf::from(&secret.file),
            })
            .collect::<Vec<_>>();
        bindings.sort_by_key(|binding| binding.binding);
        bindings
    }

    pub fn check(&self) -> Result<()> {
        validate_version(self.schema_version)?;
        // Plan both phases, so that an invalid mode fails the build and not the activation.
        for early in [true, false] {
            self.profile.phase_plan(early, Vec::new())?;
        }
        for binding in self.bindings() {
            if !binding.ciphertext.is_file() {
                bail!(
                    "host ciphertext missing for {}: {}; run renc and add the cache to git",
                    binding.binding,
                    binding.ciphertext.display()
                );
            }
        }
        Ok(())
    }
}

fn validate_version(version: u32) -> Result<()> {
    if version != PLAN_VERSION {
        bail!("unsupported deployment manifest version {version}; expected {PLAN_VERSION}");
    }
    Ok(())
}

pub enum ProfileInput {
    Legacy(Profile),
    Prepared(DeploymentManifest),
}

impl ProfileInput {
    pub fn parse(json: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(json)?;
        if let Some(version) = value.get("schemaVersion") {
            let version = u32::deserialize(version).wrap_err("invalid manifest schemaVersion")?;
            validate_version(version)?;
            Ok(Self::Prepared(serde_json::from_value(value)?))
        } else {
            Ok(Self::Legacy(serde_json::from_value(value)?))
        }
    }

    pub fn into_legacy(self) -> Result<Profile> {
        match self {
            Self::Legacy(profile) => Ok(profile),
            Self::Prepared(_) => {
                bail!("renc requires an original profile, not a deployment manifest")
            }
        }
    }

    pub fn check(&self) -> Result<()> {
        match self {
            Self::Legacy(profile) => crate::cmd::check::check(std::slice::from_ref(profile)),
            Self::Prepared(manifest) => manifest.check(),
        }
    }

    pub fn deploy(&self, early: bool) -> Result<()> {
        match self {
            Self::Legacy(profile) => profile.deploy(early),
            Self::Prepared(manifest) => {
                validate_version(manifest.schema_version)?;
                manifest.profile.deploy_prepared(early, manifest.bindings())
            }
        }
    }

    pub fn prepare(&self) -> Result<serde_json::Value> {
        let manifest;
        let prepared = match self {
            Self::Legacy(profile) => {
                manifest = DeploymentManifest::prepare(profile)?;
                &manifest
            }
            Self::Prepared(manifest) => {
                manifest.check()?;
                manifest
            }
        };
        // serde_json's map ordering makes output stable even though the legacy
        // profile uses HashMaps internally.
        Ok(serde_json::to_value(prepared)?)
    }
}
