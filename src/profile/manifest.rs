//! The deployment plan that the NixOS module builds with `vaultix plan`.
//!
//! The plan holds only what activation needs: the host keys, the host ciphertexts and
//! the installation steps of each phase. Activation does not read the original
//! ciphertexts, compute cache keys or look up placeholders.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use eyre::{Context, ContextCompat, Result, bail};
use serde::{Deserialize, Serialize};

use super::{HostKey, InsertSet, Profile, install::Install};
use crate::parser::extract_all_hashes;

pub const MANIFEST_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployPlan {
    pub schema_version: u32,
    /// Selects which of the host keys can decrypt the host ciphertexts.
    pub host_pubkey: String,
    pub host_keys: Vec<HostKey>,
    pub decrypted_mount_point: String,
    /// The phase before users are created. `None` when it has nothing to deploy.
    pub early: Option<PhasePlan>,
    /// `None` when the profile has no secrets and no templates.
    pub normal: Option<PhasePlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhasePlan {
    /// The directory that links to the new generation, such as `/run/vaultix`.
    pub link: String,
    /// The values to decrypt, by secret ID. Templates can use secrets that the other
    /// phase installs.
    pub values: BTreeMap<String, Value>,
    pub secrets: Vec<SecretTask>,
    pub templates: Vec<TemplateTask>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Value {
    /// The ciphertext that `renc` wrote for this host.
    pub ciphertext: PathBuf,
    pub insert: InsertSet,
    pub clean_placeholder: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretTask {
    /// The key of the value in [`PhasePlan::values`].
    pub value: String,
    pub install: Install,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateTask {
    pub content: String,
    pub trim: bool,
    /// Each placeholder in `content`, and the key of the value that replaces it.
    pub placeholders: BTreeMap<String, String>,
    pub install: Install,
}

impl DeployPlan {
    /// Plans the deployment of a profile in the phases in `phases`, where `true` is the
    /// early phase. `ciphertexts` maps each secret ID to its host ciphertext. Nothing is
    /// read, so a missing ciphertext is found only by [`DeployPlan::check`].
    pub fn build(
        profile: &Profile,
        ciphertexts: &BTreeMap<&str, PathBuf>,
        phases: &[bool],
    ) -> Result<Self> {
        let empty = profile.secrets.is_empty() && profile.templates.is_empty();
        let phase = |early| -> Result<Option<PhasePlan>> {
            if !phases.contains(&early) || empty || (early && profile.before_userborn.is_empty()) {
                return Ok(None);
            }
            build_phase(profile, early, ciphertexts).map(Some)
        };
        Ok(Self {
            schema_version: MANIFEST_VERSION,
            host_pubkey: profile.settings.host_pubkey.clone(),
            host_keys: profile.settings.host_keys.clone(),
            decrypted_mount_point: profile.settings.decrypted_mount_point.clone(),
            early: phase(true)?,
            normal: phase(false)?,
        })
    }

    /// Plans the phases in `phases` of a legacy profile, with the host ciphertexts in
    /// `cacheInStore`. This reads the original ciphertexts to compute the cache keys.
    pub fn from_profile(profile: &Profile, phases: &[bool]) -> Result<Self> {
        let cached = profile.cached_secrets()?;
        let ciphertexts = cached
            .into_iter()
            .map(|binding| (binding.binding, binding.ciphertext))
            .collect();
        Self::build(profile, &ciphertexts, phases)
    }

    pub fn phase(&self, early: bool) -> Option<&PhasePlan> {
        if early {
            self.early.as_ref()
        } else {
            self.normal.as_ref()
        }
    }

    /// Checks that every host ciphertext exists.
    pub fn check(&self) -> Result<()> {
        validate_version(self.schema_version)?;
        for phase in self.early.iter().chain(&self.normal) {
            for (id, value) in &phase.values {
                if !value.ciphertext.is_file() {
                    bail!(
                        "host ciphertext missing for {id}: {}; run renc and add the cache to git",
                        value.ciphertext.display()
                    );
                }
            }
        }
        Ok(())
    }
}

fn build_phase(
    profile: &Profile,
    early: bool,
    ciphertexts: &BTreeMap<&str, PathBuf>,
) -> Result<PhasePlan> {
    let in_phase = |id: &str| profile.before_userborn.iter().any(|item| item == id) == early;
    let link = if early {
        &profile.settings.decrypted_dir_for_user
    } else {
        &profile.settings.decrypted_dir
    };

    let mut secrets = profile
        .secrets
        .iter()
        .filter(|(_, secret)| in_phase(&secret.id))
        .map(|(id, secret)| {
            Ok(SecretTask {
                value: id.clone(),
                install: secret
                    .install
                    .plan(Path::new(link))
                    .wrap_err_with(|| format!("cannot install secret `{id}`"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    secrets.sort_by(|a, b| a.value.cmp(&b.value));

    // The hash in each placeholder, and the secret that replaces it.
    let placeholders = profile
        .secrets
        .iter()
        .filter_map(|(id, secret)| {
            let placeholder = profile.placeholder.get_braced_from_id(&secret.id)?;
            let mut hashes = Vec::new();
            extract_all_hashes(placeholder, &mut hashes);
            Some((placeholder, hashes, id))
        })
        .collect::<Vec<_>>();
    let mut templates = profile
        .templates
        .iter()
        .filter(|(id, _)| in_phase(id))
        .map(|(id, template)| {
            let used = template.parse_hash_str_list()?;
            let placeholders = placeholders
                .iter()
                .filter(|(_, hashes, _)| {
                    hashes
                        .iter()
                        .any(|hash| hex::decode(hash).is_ok_and(|hash| used.contains(&hash)))
                })
                .map(|(placeholder, _, value)| ((*placeholder).to_owned(), (*value).clone()))
                .collect();
            Ok((
                id,
                TemplateTask {
                    content: template.content.clone(),
                    trim: template.trim,
                    placeholders,
                    install: template
                        .install
                        .plan(Path::new(link))
                        .wrap_err_with(|| format!("cannot install template `{id}`"))?,
                },
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    templates.sort_by(|a, b| a.0.cmp(b.0));

    let needed = secrets
        .iter()
        .map(|task| &task.value)
        .chain(
            templates
                .iter()
                .flat_map(|(_, task)| task.placeholders.values()),
        )
        .collect::<BTreeSet<_>>();
    let values = needed
        .into_iter()
        .map(|id| {
            let secret = &profile.secrets[id];
            let ciphertext = ciphertexts
                .get(id.as_str())
                .wrap_err_with(|| format!("no host ciphertext for secret `{id}`"))?;
            Ok((
                id.clone(),
                Value {
                    ciphertext: ciphertext.clone(),
                    insert: secret.insert.clone(),
                    clean_placeholder: secret.clean_placeholder,
                },
            ))
        })
        .collect::<Result<_>>()?;

    Ok(PhasePlan {
        link: link.clone(),
        values,
        secrets,
        templates: templates.into_iter().map(|(_, task)| task).collect(),
    })
}

fn validate_version(version: u32) -> Result<()> {
    if version != MANIFEST_VERSION {
        bail!("unsupported deployment manifest version {version}; expected {MANIFEST_VERSION}");
    }
    Ok(())
}

/// The early and the normal phase, for [`DeployPlan::build`].
pub const BOTH_PHASES: &[bool] = &[true, false];

pub enum ProfileInput {
    Legacy(Profile),
    Prepared(DeployPlan),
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
            Self::Prepared(plan) => plan.check(),
        }
    }

    pub fn deploy(&self, early: bool) -> Result<()> {
        match self {
            // Like a plan from an older build, an error in the other phase, such as an
            // invalid mode, does not stop this phase. `plan` checks both phases.
            Self::Legacy(profile) => DeployPlan::from_profile(profile, &[early])?.deploy(early),
            Self::Prepared(plan) => plan.deploy(early),
        }
    }

    pub fn prepare(&self) -> Result<serde_json::Value> {
        let plan = match self {
            Self::Legacy(profile) => DeployPlan::from_profile(profile, BOTH_PHASES)?,
            Self::Prepared(plan) => plan.clone(),
        };
        plan.check()?;
        // Sort the keys of `insert`, which is a HashMap, so that the output is stable.
        Ok(serde_json::to_value(plan)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::install::Target;
    use serde_json::json;

    fn secret(id: &str, path: &str, mode: &str) -> serde_json::Value {
        json!({
            "id": id, "file": "original-not-present", "name": id,
            "owner": "root", "group": "root", "mode": mode, "path": path,
            "insert": {}, "cleanPlaceholder": false
        })
    }

    fn profile(
        secrets: serde_json::Value,
        templates: serde_json::Value,
        before_userborn: &[&str],
        placeholder: serde_json::Value,
    ) -> Profile {
        serde_json::from_value(json!({
            "settings": {
                "decryptedDir": "/normal", "decryptedDirForUser": "/early",
                "decryptedMountPoint": "/mount", "hostIdentifier": "host",
                "hostPubkey": "public", "hostKeys": [], "cacheInStore": "/cache"
            },
            "secrets": secrets,
            "templates": templates,
            "beforeUserborn": before_userborn,
            "placeholder": placeholder
        }))
        .unwrap()
    }

    fn build(profile: &Profile) -> Result<DeployPlan> {
        build_phases(profile, BOTH_PHASES)
    }

    fn build_phases(profile: &Profile, phases: &[bool]) -> Result<DeployPlan> {
        let ciphertexts = profile
            .secrets
            .keys()
            .map(|id| (id.as_str(), PathBuf::from(format!("/cache/{id}"))))
            .collect();
        DeployPlan::build(profile, &ciphertexts, phases)
    }

    #[test]
    fn a_phase_is_planned_without_the_errors_of_the_other_phase() {
        let profile = profile(
            json!({
                "early": secret("early", "/early/early", "0400"),
                "normal": secret("normal", "/normal/normal", "u=r")
            }),
            json!({}),
            &["early"],
            json!({}),
        );
        let error = build(&profile).unwrap_err();
        assert!(
            format!("{error:#}").contains("cannot install secret `normal`"),
            "{error:#}"
        );
        let plan = build_phases(&profile, &[true]).unwrap();
        assert!(plan.normal.is_none());
        assert_eq!(plan.early.unwrap().secrets[0].value, "early");
        assert!(build_phases(&profile, &[false]).is_err());
    }

    #[test]
    fn early_template_reads_normal_secret_without_installing_it_or_unrelated_values() {
        let placeholder = format!("{{{{ {} }}}}", "a".repeat(64));
        let profile = profile(
            json!({
                "own": secret("own", "/unused", "0400"),
                "dependency": secret("dependency", "/unused", "0400"),
                "unused": secret("unused", "/unused", "0400")
            }),
            json!({ "early-template": {
                "name": "early-template", "content": placeholder, "trim": true,
                "owner": "root", "group": "root", "mode": "0400", "path": "/unused-template"
            } }),
            &["own", "early-template"],
            json!({ "dependency": placeholder }),
        );
        let plan = build(&profile).unwrap();
        let early = plan.early.as_ref().unwrap();
        assert_eq!(
            early
                .secrets
                .iter()
                .map(|task| &*task.value)
                .collect::<Vec<_>>(),
            ["own"]
        );
        assert_eq!(
            early.values.keys().map(String::as_str).collect::<Vec<_>>(),
            ["dependency", "own"]
        );
        assert_eq!(early.values["own"].ciphertext, Path::new("/cache/own"));
        assert_eq!(
            early.templates[0].placeholders,
            BTreeMap::from([(placeholder, "dependency".to_owned())])
        );
        let normal = plan.normal.as_ref().unwrap();
        assert_eq!(
            normal.values.keys().map(String::as_str).collect::<Vec<_>>(),
            ["dependency", "unused"]
        );
        assert!(normal.templates.is_empty());
    }

    #[test]
    fn installs_are_planned_against_the_directory_of_the_phase() {
        let profile = profile(
            json!({
                "early": secret("early", "/early/early", "0600"),
                // A normal secret written to the default directory of the other phase.
                "normal": secret("normal", "/early/normal", "0440")
            }),
            json!({}),
            &["early"],
            json!({}),
        );
        let plan = build(&profile).unwrap();
        let early = &plan.early.as_ref().unwrap().secrets[0].install;
        assert_eq!(early.target, Target::Generation(PathBuf::from("early")));
        assert_eq!(early.mode, 0o600);
        let normal = &plan.normal.as_ref().unwrap();
        assert_eq!(normal.link, "/normal");
        assert_eq!(
            normal.secrets[0].install.target,
            Target::Path(PathBuf::from("/early/normal"))
        );
        assert_eq!(normal.secrets[0].install.mode, 0o440);
    }

    #[test]
    fn phases_without_work_are_left_out() {
        let only_normal = profile(
            json!({ "a": secret("a", "/normal/a", "0400") }),
            json!({}),
            &[],
            json!({}),
        );
        let plan = build(&only_normal).unwrap();
        assert!(plan.early.is_none() && plan.normal.is_some());

        let empty = profile(json!({}), json!({}), &["a"], json!({}));
        let plan = build(&empty).unwrap();
        assert!(plan.early.is_none() && plan.normal.is_none());

        // The normal phase still runs when every secret is early, so that it replaces
        // the previous generation.
        let all_early = profile(
            json!({ "a": secret("a", "/early/a", "0400") }),
            json!({}),
            &["a"],
            json!({}),
        );
        let normal = build(&all_early).unwrap().normal.unwrap();
        assert!(normal.secrets.is_empty() && normal.values.is_empty());
    }

    #[test]
    fn invalid_mode_names_the_secret() {
        let profile = profile(
            json!({ "normal": secret("normal", "/normal/normal", "a+r") }),
            json!({}),
            &[],
            json!({}),
        );
        let error = format!("{:#}", build(&profile).unwrap_err());
        assert!(error.contains("cannot install secret `normal`"), "{error}");
        assert!(error.contains("invalid mode `a+r`"), "{error}");
    }

    #[test]
    fn plan_survives_a_round_trip_and_rejects_other_versions() {
        let profile = profile(
            json!({ "a": secret("a", "/normal/a", "0400") }),
            json!({}),
            &[],
            json!({}),
        );
        let plan = build(&profile).unwrap();
        let json = serde_json::to_string(&plan).unwrap();
        let ProfileInput::Prepared(parsed) = ProfileInput::parse(&json).unwrap() else {
            panic!("a plan must parse as a plan");
        };
        assert_eq!(parsed, plan);
        for version in [1, 3] {
            let error = ProfileInput::parse(&json!({ "schemaVersion": version }).to_string())
                .err()
                .unwrap()
                .to_string();
            assert_eq!(
                error,
                format!("unsupported deployment manifest version {version}; expected 2")
            );
        }
    }
}
