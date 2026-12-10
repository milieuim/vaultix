use std::collections::HashSet;

use eyre::Result;

use super::{CachedSecret, Profile, Secret, Template};
use crate::parser::extract_all_hashes;

pub struct PhasePlan<'a> {
    pub secrets: Vec<(&'a str, &'a Secret)>,
    pub templates: Vec<(&'a str, &'a Template)>,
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
        let mut secrets = self
            .secrets
            .iter()
            .filter(|(_, secret)| in_phase(&secret.id))
            .map(|(id, secret)| (id.as_str(), secret))
            .collect::<Vec<_>>();
        let mut templates = self
            .templates
            .iter()
            .filter(|(id, _)| in_phase(id))
            .map(|(id, template)| (id.as_str(), template))
            .collect::<Vec<_>>();
        secrets.sort_by_key(|(id, _)| *id);
        templates.sort_by_key(|(id, _)| *id);
        let mut needed = secrets.iter().map(|(id, _)| *id).collect::<HashSet<_>>();
        let mut referenced_hashes = HashSet::new();
        for (_, template) in &templates {
            referenced_hashes.extend(template.parse_hash_str_list()?);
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
            phase.secrets.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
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
}
