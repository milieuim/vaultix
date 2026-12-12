use std::{collections::HashSet, path::Path};

use eyre::{Context, Result};

use super::{CachedSecret, Profile, Secret, Template, install::Install};
use crate::parser::extract_all_hashes;

/// A secret or a template to install in this phase.
pub struct Task<'a, T> {
    pub id: &'a str,
    pub item: &'a T,
    pub install: Install<'a>,
}

pub struct PhasePlan<'a> {
    pub secrets: Vec<Task<'a, Secret>>,
    pub templates: Vec<Task<'a, Template>>,
    pub bindings: Vec<CachedSecret<'a>>,
}

impl Profile {
    /// Installation phase and decryption dependencies differ: an early template
    /// may read a secret that is only installed in the normal phase.
    pub fn phase_plan<'a>(
        &'a self,
        early: bool,
        bindings: Vec<CachedSecret<'a>>,
    ) -> Result<PhasePlan<'a>> {
        let in_phase = |id: &str| self.before_userborn.iter().any(|item| item == id) == early;
        let phase_dir = Path::new(if early {
            &self.settings.decrypted_dir_for_user
        } else {
            &self.settings.decrypted_dir
        });
        let mut secrets = self
            .secrets
            .iter()
            .filter(|(_, secret)| in_phase(&secret.id))
            .map(|(id, secret)| {
                Ok(Task {
                    id,
                    item: secret,
                    install: secret
                        .install
                        .plan(phase_dir)
                        .wrap_err_with(|| format!("cannot install secret `{id}`"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut templates = self
            .templates
            .iter()
            .filter(|(id, _)| in_phase(id))
            .map(|(id, template)| {
                Ok(Task {
                    id,
                    item: template,
                    install: template
                        .install
                        .plan(phase_dir)
                        .wrap_err_with(|| format!("cannot install template `{id}`"))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        secrets.sort_by_key(|task| task.id);
        templates.sort_by_key(|task| task.id);
        let mut needed = secrets.iter().map(|task| task.id).collect::<HashSet<_>>();
        let mut referenced_hashes = HashSet::new();
        for task in &templates {
            referenced_hashes.extend(task.item.parse_hash_str_list()?);
        }
        if !referenced_hashes.is_empty() {
            for (binding, secret) in &self.secrets {
                if let Some(placeholder) = self.placeholder.get_braced_from_id(&secret.id) {
                    let mut hashes = Vec::new();
                    extract_all_hashes(placeholder, &mut hashes);
                    if hashes.into_iter().any(|hash| {
                        hex::decode(hash).is_ok_and(|hash| referenced_hashes.contains(&hash))
                    }) {
                        needed.insert(binding.as_str());
                    }
                }
            }
        }
        Ok(PhasePlan {
            secrets,
            templates,
            bindings: bindings
                .into_iter()
                .filter(|binding| needed.contains(binding.binding))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn early_template_reads_normal_secret_without_installing_it_or_unrelated_values() {
        let placeholder = format!("{{{{ {} }}}}", "a".repeat(64));
        let secret = |id: &str| {
            json!({
                "id": id, "file": "original-not-present", "name": id,
                "owner": "root", "group": "root", "mode": "0400", "path": "/unused",
                "insert": {}, "cleanPlaceholder": false
            })
        };
        let profile: Profile = serde_json::from_value(json!({
            "settings": {
                "decryptedDir": "/normal", "decryptedDirForUser": "/early",
                "decryptedMountPoint": "/mount", "hostIdentifier": "host",
                "hostPubkey": "public", "hostKeys": [], "cacheInStore": "/cache"
            },
            "secrets": { "own": secret("own"), "dependency": secret("dependency"), "unused": secret("unused") },
            "templates": { "early-template": {
                "name": "early-template", "content": placeholder, "trim": true,
                "owner": "root", "group": "root", "mode": "0400", "path": "/unused-template"
            } },
            "beforeUserborn": ["own", "early-template"],
            "placeholder": { "dependency": placeholder }
        })).unwrap();
        let bindings = profile
            .secrets
            .iter()
            .map(|(binding, secret)| CachedSecret {
                binding,
                secret,
                ciphertext: PathBuf::from("host-ciphertext-not-present"),
            })
            .collect();
        let phase = profile.phase_plan(true, bindings).unwrap();
        assert_eq!(
            phase.secrets.iter().map(|task| task.id).collect::<Vec<_>>(),
            ["own"]
        );
        let needed = phase
            .bindings
            .iter()
            .map(|binding| binding.binding)
            .collect::<HashSet<_>>();
        assert_eq!(needed, HashSet::from(["own", "dependency"]));
        assert_eq!(phase.templates.len(), 1);
    }

    fn install_profile(normal_mode: &str) -> Profile {
        let secret = |id: &str, path: &str, mode: &str| {
            json!({
                "id": id, "file": "original-not-present", "name": id,
                "owner": "root", "group": "root", "mode": mode, "path": path,
                "insert": {}, "cleanPlaceholder": false
            })
        };
        serde_json::from_value(json!({
            "settings": {
                "decryptedDir": "/normal", "decryptedDirForUser": "/early",
                "decryptedMountPoint": "/mount", "hostIdentifier": "host",
                "hostPubkey": "public", "hostKeys": [], "cacheInStore": "/cache"
            },
            "secrets": {
                "early": secret("early", "/early/early", "0600"),
                // A normal secret written to the default directory of the other phase.
                "normal": secret("normal", "/early/normal", normal_mode)
            },
            "templates": {},
            "beforeUserborn": ["early"],
            "placeholder": {}
        }))
        .unwrap()
    }

    #[test]
    fn installs_are_planned_against_the_directory_of_the_phase() {
        use crate::profile::install::Target;
        let profile = install_profile("0440");
        let early = profile.phase_plan(true, Vec::new()).unwrap();
        assert_eq!(
            early.secrets[0].install.target,
            Target::Generation(Path::new("early"))
        );
        assert_eq!(early.secrets[0].install.mode, 0o600);
        let normal = profile.phase_plan(false, Vec::new()).unwrap();
        assert_eq!(
            normal.secrets[0].install.target,
            Target::Path(Path::new("/early/normal"))
        );
        assert_eq!(normal.secrets[0].install.mode, 0o440);
    }

    #[test]
    fn invalid_mode_names_the_secret_and_fails_only_its_phase() {
        let profile = install_profile("a+r");
        assert!(profile.phase_plan(true, Vec::new()).is_ok());
        let error = format!("{:#}", profile.phase_plan(false, Vec::new()).err().unwrap());
        assert!(error.contains("cannot install secret `normal`"), "{error}");
        assert!(error.contains("invalid mode `a+r`"), "{error}");
    }
}
