//! The deployment plan that the NixOS module builds with `vaultix plan`.
//!
//! The plan holds only what activation needs: the host keys, the host ciphertexts and
//! the installation steps of each phase. Activation does not read the original
//! ciphertexts, compute cache keys or look up placeholders.

mod dependencies;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use dependencies::Mismatch;
use eyre::{Context, ContextCompat, Result, bail};
use serde::{Deserialize, Serialize};

use super::{HostKey, InsertSet, Profile, install::Install};
use crate::{parser::extract_all_hashes, util::cache::is_usable_cache_file};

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

impl PhasePlan {
    /// A template may depend on a value installed only in the other phase.
    /// Use binding IDs here since two bindings can transform the same ciphertext differently.
    fn value_references(&self) -> impl Iterator<Item = (&str, &Install)> {
        self.secrets
            .iter()
            .map(|task| (task.value.as_str(), &task.install))
            .chain(self.templates.iter().flat_map(|task| {
                task.placeholders
                    .values()
                    .map(|id| (id.as_str(), &task.install))
            }))
    }

    fn reference_ids(&self) -> Vec<&str> {
        self.value_references().map(|(id, _)| id).collect()
    }

    /// Activation decrypts every entry in values, so require exactly the referenced IDs.
    pub fn validate(&self) -> Result<()> {
        let values: Vec<_> = self.values.keys().map(String::as_str).collect();
        match dependencies::validate(&self.reference_ids(), &values) {
            Err(Mismatch::Missing(i)) => {
                let (id, install) = self
                    .value_references()
                    .nth(i)
                    .wrap_err("invalid reference index")?;
                bail!("missing value `{id}` for `{}`", install.name);
            }
            Err(Mismatch::Unreferenced(i)) => {
                bail!(
                    "unreferenced value `{}` in phase `{}`",
                    values[i],
                    self.link
                );
            }
            Ok(()) => {}
        }
        for install in self
            .secrets
            .iter()
            .map(|task| &task.install)
            .chain(self.templates.iter().map(|task| &task.install))
        {
            install.validate(Path::new(&self.link))?;
        }
        Ok(())
    }
}

impl DeployPlan {
    /// Resolve ciphertexts after collecting the selected phases' template dependencies.
    pub fn build(
        profile: &Profile,
        phases: &[bool],
        mut resolve: impl FnMut(&str) -> Result<PathBuf>,
    ) -> Result<Self> {
        let empty = profile.secrets.is_empty() && profile.templates.is_empty();
        let mut phase = |early| -> Result<Option<PhasePlan>> {
            if !phases.contains(&early) || empty || (early && profile.before_userborn.is_empty()) {
                return Ok(None);
            }
            build_phase(profile, early, &mut resolve).map(Some)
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
        Self::build(profile, phases, profile.ciphertext_resolver())
    }

    pub fn phase(&self, early: bool) -> Option<&PhasePlan> {
        if early {
            self.early.as_ref()
        } else {
            self.normal.as_ref()
        }
    }

    /// Checks that every host ciphertext is a nonempty regular file.
    pub fn check(&self) -> Result<()> {
        validate_version(self.schema_version)?;
        for phase in self.early.iter().chain(&self.normal) {
            phase.validate()?;
            for (id, value) in &phase.values {
                if !is_usable_cache_file(&value.ciphertext)? {
                    bail!(
                        "host ciphertext missing or invalid for {id}: {}; run renc and add the cache to git",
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
    resolve: &mut impl FnMut(&str) -> Result<PathBuf>,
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

    let mut phase = PhasePlan {
        link: link.clone(),
        values: BTreeMap::new(),
        secrets,
        templates: templates.into_iter().map(|(_, task)| task).collect(),
    };
    let mut needed: Vec<_> = dependencies::unique(&phase.reference_ids())
        .into_iter()
        .collect();
    // Preserve deterministic resolution and error order across hash seeds.
    needed.sort_unstable();
    phase.values = needed
        .into_iter()
        .map(|id| {
            let secret = &profile.secrets[&id];
            let ciphertext = resolve(&id)?;
            Ok((
                id,
                Value {
                    ciphertext,
                    insert: secret.insert.clone(),
                    clean_placeholder: secret.clean_placeholder,
                },
            ))
        })
        .collect::<Result<_>>()?;

    Ok(phase)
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
        DeployPlan::build(profile, phases, |id| {
            Ok(PathBuf::from(format!("/cache/{id}")))
        })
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
    fn repeated_template_references_need_one_value_and_only_in_the_selected_phase() {
        let placeholder = format!("{{{{ {} }}}}", "a".repeat(64));
        let template = |name: &str| {
            json!({
                "name": name, "content": placeholder, "trim": true,
                "owner": "root", "group": "root", "mode": "0400", "path": format!("/early/{name}")
            })
        };
        let profile = profile(
            json!({ "dependency": secret("dependency", "/normal/dependency", "0400") }),
            json!({ "one": template("one"), "two": template("two") }),
            &["one", "two"],
            json!({ "dependency": placeholder }),
        );
        let mut plan = build(&profile).unwrap();
        let early = plan.early.as_mut().unwrap();
        assert_eq!(early.values.len(), 1);
        early.validate().unwrap();
        early
            .values
            .insert("alias".into(), early.values["dependency"].clone());
        let error = plan.deploy(true).unwrap_err();
        assert!(
            error.to_string().contains("unreferenced value `alias`"),
            "{error}"
        );
        plan.normal.as_ref().unwrap().validate().unwrap();
    }

    #[test]
    fn resolves_each_required_binding_once_in_sorted_order() {
        let alpha = format!("{{{{ {} }}}}", "a".repeat(64));
        let beta = format!("{{{{ {} }}}}", "b".repeat(64));
        let profile = profile(
            json!({
                "α": secret("α", "/normal/α", "0400"),
                "β": secret("β", "/early/β", "0400"),
                "unused": secret("unused", "/normal/unused", "0400"),
            }),
            json!({ "early-template": {
                "name": "rendered", "content": format!("{beta}{alpha}{beta}"), "trim": true,
                "owner": "root", "group": "root", "mode": "0400", "path": "/early/rendered"
            }}),
            &["β", "early-template"],
            json!({ "α": alpha, "β": beta }),
        );
        let mut resolved = Vec::new();
        let plan = DeployPlan::build(&profile, &[true], |id| {
            resolved.push(id.to_owned());
            Ok(PathBuf::from("/cache/shared"))
        })
        .unwrap();
        assert_eq!(resolved, ["α", "β"]);
        let mut phase = plan.early.unwrap();
        phase.validate().unwrap();
        assert_eq!(phase.secrets.len(), 1);
        assert_eq!(phase.secrets[0].value, "β");

        // A missing secret wins over a missing template binding and an extra value.
        let value = phase.values.remove("β").unwrap();
        phase.values.remove("α");
        phase.values.insert("extra".into(), value.clone());
        assert_eq!(
            phase.validate().unwrap_err().to_string(),
            "missing value `β` for `β`"
        );
        phase.values.insert("β".into(), value);
        assert_eq!(
            phase.validate().unwrap_err().to_string(),
            "missing value `α` for `rendered`"
        );
    }

    #[test]
    fn phase_validation_matches_set_equality_for_small_inputs() {
        // Include two spellings that differ only by Unicode normalization.
        let ids = ["", "token", "é", "e\u{301}"];
        let subset = |mask: u8| {
            ids.iter()
                .copied()
                .enumerate()
                .filter_map(|(i, id)| (mask & (1 << i) != 0).then_some(id))
                .collect::<Vec<_>>()
        };
        for references in (0..16).map(subset) {
            let mut repeated = references.clone();
            repeated.reverse();
            repeated.extend_from_slice(&references);
            for values in (0..16).map(subset) {
                let missing = repeated.iter().position(|id| !values.contains(id));
                let extra = values.iter().position(|id| !repeated.contains(id));
                match dependencies::validate(&repeated, &values) {
                    Ok(()) => assert_eq!(references, values),
                    Err(Mismatch::Missing(index)) => assert_eq!(missing, Some(index)),
                    Err(Mismatch::Unreferenced(index)) => {
                        assert!(missing.is_none());
                        assert_eq!(extra, Some(index));
                    }
                }
            }
        }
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
    fn empty_early_deploy_does_not_read_normal_sources() {
        let profile = profile(
            json!({ "normal": secret("normal", "/normal/normal", "0400") }),
            json!({}),
            &[],
            json!({}),
        );
        ProfileInput::Legacy(profile).deploy(true).unwrap();
    }

    #[test]
    fn invalid_tasks_fail_before_deployment() {
        let profile = profile(
            json!({ "a": secret("a", "/normal/a", "0400") }),
            json!({ "t": {
                "name": "t", "content": "literal", "trim": true,
                "owner": "root", "group": "root", "mode": "0400", "path": "/normal/t"
            } }),
            &[],
            json!({}),
        );
        let plan = serde_json::to_value(build(&profile).unwrap()).unwrap();
        for (path, value, expected) in [
            ("/normal/secrets/0/value", json!("bad"), "missing value"),
            ("/normal/secrets", json!([]), "unreferenced value `a`"),
            (
                "/normal/secrets/0/install/target",
                json!({"generation": "../0/a"}),
                "invalid generation path",
            ),
            (
                "/normal/templates/0/install/target",
                json!({"generation": "/normal/a"}),
                "invalid generation path",
            ),
            (
                "/normal/templates/0/install/target",
                json!({"path": "/normal/a"}),
                "inside the active link",
            ),
            (
                "/normal/templates/0/placeholders",
                json!({"placeholder": "bad"}),
                "missing value",
            ),
            (
                "/normal/secrets/0/install/mode",
                json!(0o10000),
                "invalid mode",
            ),
            (
                "/normal/templates/0/install/mode",
                json!(0o10000),
                "invalid mode",
            ),
        ] {
            let mut invalid = plan.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            let input = ProfileInput::parse(&invalid.to_string()).unwrap();
            input.deploy(true).unwrap();
            for error in [
                input.check().unwrap_err(),
                input.prepare().unwrap_err(),
                input.deploy(false).unwrap_err(),
            ] {
                assert!(error.to_string().contains(expected), "{path}: {error}");
            }
        }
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
