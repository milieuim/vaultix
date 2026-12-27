mod transaction;

use std::{fs, io::ErrorKind, path::Path};
use transaction::Transaction;
use zeroize::Zeroizing;

use crate::{
    parser::recipient::ssh_host_key_type,
    profile::{HostKey, manifest::DeployPlan},
    util::{
        decrypt::decrypt_values,
        secbuf::{Plain, SecBuf},
    },
};

use crate::util::callback::UiCallbacks;
use age::{Identity, IdentityFile};
use eyre::{Context, ContextCompat, Result, bail, eyre};
use log::{debug, error, info};
use sys_mount::{Mount, MountFlags, SupportedFilesystems};

impl HostKey {
    pub fn get_identities(&self) -> Result<Vec<Box<dyn Identity>>> {
        match self.r#type.as_str() {
            "ed25519" | "rsa" => {
                let content = fs::read_to_string(&self.path)
                    .wrap_err_with(|| eyre!("reading ssh host key error: {}", self.path))?;
                let identity = age::ssh::Identity::from_buffer(content.as_bytes(), None)
                    .map_err(|e| eyre!("convert age identity from ssh key error: {}", e))?;
                let identity = identity.with_callbacks(UiCallbacks::new());
                Ok(vec![Box::new(identity)])
            }
            _ => {
                let identity_file =
                    IdentityFile::from_file(self.path.clone()).wrap_err_with(|| {
                        eyre!("reading age host identity file error: {}", self.path)
                    })?;
                #[cfg(feature = "plugin")]
                let identity_file = identity_file.with_callbacks(UiCallbacks::new());
                let identities = identity_file
                    .into_identities()
                    .map(|identities| {
                        identities
                            .into_iter()
                            .map(|i| i as Box<dyn Identity>)
                            .collect()
                    })
                    .wrap_err_with(|| eyre!("parsing age identity from {} error", self.path))?;
                Ok(identities)
            }
        }
    }
}

impl DeployPlan {
    pub fn get_host_key_identities(&self) -> Result<Vec<Box<dyn Identity>>> {
        let maybe_ssh_type = ssh_host_key_type(&self.host_pubkey)?;

        let ret = match maybe_ssh_type {
            Some(ssh_key_type) => {
                debug!("determined host ssh key type: {}", ssh_key_type);

                let keys: Vec<Box<dyn Identity>> = self
                    .host_keys
                    .iter()
                    .filter(|k| k.r#type == ssh_key_type)
                    .filter_map(|k| {
                        debug!("found host private key that matches type: {k:?}");
                        match k.get_identities() {
                            Ok(idents) => Some(idents),
                            Err(e) => {
                                error!("parse identity error: {e}");
                                None
                            }
                        }
                    })
                    .flatten()
                    .collect();

                if keys.is_empty() {
                    let configured_types = self
                        .host_keys
                        .iter()
                        .map(|key| key.r#type.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "No usable `{ssh_key_type}` host private key found in vaultix.settings.hostKeys \
                         (configured types: [{configured_types}]). Vaultix's age backend supports only \
                         Ed25519 and RSA SSH keys. Configure an Ed25519 or RSA host key and set \
                         vaultix.settings.hostPubkey to its public key."
                    )
                }
                keys
            }
            None => {
                debug!("host key is not SSH; looking for age host private key");

                let keys: Vec<Box<dyn Identity>> = self
                    .host_keys
                    .iter()
                    .filter(|k| k.r#type == "age")
                    .filter_map(|k| {
                        debug!("found age host private key: {k:?}");
                        match k.get_identities() {
                            Ok(idents) => Some(idents),
                            Err(e) => {
                                error!("parse identity error: {e}");
                                None
                            }
                        }
                    })
                    .flatten()
                    .collect();

                if keys.is_empty() {
                    let configured_types = self
                        .host_keys
                        .iter()
                        .map(|key| key.r#type.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "No usable `age` host private key found in vaultix.settings.hostKeys \
                         (configured types: [{configured_types}]). When vaultix.settings.hostPubkey is an age recipient, \
                         configure an age identity file (with type = \"age\") in vaultix.settings.hostKeys."
                    )
                }
                keys
            }
        };

        Ok(ret)
    }

    fn ensure_mount(&self) -> Result<()> {
        let path = &self.decrypted_mount_point;
        match fs::read_dir(path) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).wrap_err("read mountpoint"),
        }
        if !SupportedFilesystems::new()?.is_supported("ramfs") {
            bail!("ramfs not supported! Refusing extract secret since it will write to disk");
        }
        info!("creating mount point {path}");
        fs::create_dir_all(path)?;
        Mount::builder()
            .fstype("ramfs")
            .flags(MountFlags::NOSUID)
            .data("relatime")
            .data("mode=751")
            .mount(String::default(), path.as_str())
            .map(|_| ())
            .wrap_err("mount ramfs")
    }

    /// Extracts the secrets of a phase to `<decryptedMountPoint>/<phase>/<generation>`, and
    /// links the directory of the phase, such as `/run/vaultix`, to that generation.
    pub fn deploy(&self, early: bool) -> Result<()> {
        let Some(phase) = self.phase(early) else {
            if early {
                info!("nothing needs to deploy before userborn. finish");
            } else {
                info!("nothing needs to deploy. finish");
            }
            return Ok(());
        };
        phase.validate()?;
        // Load host keys only when this phase has values to decrypt, and before touching
        // the decrypted directories, so that key errors are reported first.
        let host_prv_keys = if phase.values.is_empty() {
            Vec::new()
        } else {
            self.get_host_key_identities()?
        };

        let plain_map = decrypt_values(&phase.values, &host_prv_keys)
            .wrap_err("decrypt failed, please delete cache dir and try re-encrypt")?;

        self.ensure_mount()?;
        let directory =
            Path::new(&self.decrypted_mount_point).join(if early { "early" } else { "normal" });
        let mut transaction = Transaction::begin(&directory, Path::new(&phase.link))?;

        let plaintext = |id: &str| {
            plain_map
                .get(id)
                .wrap_err_with(|| eyre!("decrypted content of {id} must be found"))
        };

        for task in &phase.secrets {
            transaction.stage(&task.install, plaintext(&task.value)?)?;
        }
        for task in &phase.templates {
            let mut template = Zeroizing::new(task.content.clone());
            for (placeholder, value) in &task.placeholders {
                let lossy;
                let inserted = match String::from_utf8_lossy(plaintext(value)?.inner_ref()) {
                    std::borrow::Cow::Borrowed(text) => text,
                    std::borrow::Cow::Owned(text) => {
                        lossy = Zeroizing::new(text);
                        lossy.as_str()
                    }
                };
                let inserted = if task.trim { inserted.trim() } else { inserted };
                template = Zeroizing::new(template.replace(placeholder.as_str(), inserted));
            }
            transaction.stage(&task.install, &SecBuf::<Plain>::from_text(template))?;
        }
        transaction.commit()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::profile::{
        Profile,
        manifest::{BOTH_PHASES, DeployPlan},
    };

    /// Plans the profile without reading files, so that the tests run under Miri isolation.
    fn plan(profile: &Profile) -> DeployPlan {
        DeployPlan::build(profile, BOTH_PHASES, |_| {
            Ok(PathBuf::from("/nonexistent/host-ciphertext"))
        })
        .unwrap()
    }

    fn deploy_error(profile: &Profile) -> String {
        plan(profile).deploy(false).unwrap_err().to_string()
    }

    fn hybrid_only_profile(host_pubkey: &str) -> Profile {
        serde_json::from_value(serde_json::json!({
            "settings": {
                "decryptedDir": "/run/vaultix",
                "decryptedDirForUser": "/run/vaultix-for-user",
                "decryptedMountPoint": "/run/vaultix.d",
                "hostIdentifier": "hybrid-only",
                "hostPubkey": host_pubkey,
                "hostKeys": [{
                    "type": "mldsa44-ed25519",
                    "path": "/nonexistent/ssh_host_mldsa44_ed25519_key"
                }],
                "cacheInStore": "/nonexistent/cache"
            },
            "secrets": {
                "test": {
                    "id": "test", "name": "test", "file": "/nonexistent/source.age",
                    "group": "root", "mode": "0400", "owner": "root",
                    "path": "/run/vaultix/test", "insert": {}, "cleanPlaceholder": false
                }
            },
            "templates": {},
            "beforeUserborn": [],
            "placeholder": {}
        }))
        .unwrap()
    }

    #[test]
    fn deploy_explains_unsupported_hybrid_public_key() {
        let profile = hybrid_only_profile("ssh-mldsa44-ed25519 AAAA host");
        let error = deploy_error(&profile);
        assert!(error.contains("Unsupported SSH host key type `ssh-mldsa44-ed25519`"));
        assert!(error.contains("Ed25519 or RSA host key"));
        assert!(error.contains("vaultix.settings.hostPubkey"));
    }

    #[test]
    fn deploy_reports_available_types_when_ed25519_private_key_is_missing() {
        let profile = hybrid_only_profile("ssh-ed25519 AAAA host");
        let error = deploy_error(&profile);
        assert!(error.contains("No usable `ed25519` host private key"));
        assert!(error.contains("vaultix.settings.hostKeys"));
        assert!(error.contains("configured types: [mldsa44-ed25519]"));
        assert!(error.contains("vaultix.settings.hostPubkey"));
    }

    #[test]
    fn deploy_reports_available_types_when_age_private_key_is_missing() {
        let profile = hybrid_only_profile(
            "age1tag1qt9zth2grnsy2dpen50lg3vtzheu52fvrvkeed3gc9ne5jyecn0j265s25j",
        );
        let error = deploy_error(&profile);
        assert!(error.contains("No usable `age` host private key"));
        assert!(error.contains("vaultix.settings.hostKeys"));
        assert!(error.contains("configured types: [mldsa44-ed25519]"));
        assert!(error.contains("vaultix.settings.hostPubkey"));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn get_host_key_identities_loads_age_identity_file() {
        use age::secrecy::ExposeSecret;
        #[expect(deprecated)]
        let id = age::x25519::Identity::generate();
        let pubkey = id.to_public().to_string();
        let id_str = id.to_string();

        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("vaultix_deploy_test_{epoch}"));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let key_file = temp_dir.join("identity.txt");
        std::fs::write(&key_file, id_str.expose_secret()).unwrap();

        let profile: Profile = serde_json::from_value(serde_json::json!({
            "settings": {
                "decryptedDir": "/run/vaultix",
                "decryptedDirForUser": "/run/vaultix-for-user",
                "decryptedMountPoint": "/run/vaultix.d",
                "hostIdentifier": "age-host",
                "hostPubkey": pubkey,
                "hostKeys": [{
                    "type": "age",
                    "path": key_file.to_str().unwrap()
                }],
                "cacheInStore": "/nonexistent/cache"
            },
            "secrets": {},
            "templates": {},
            "beforeUserborn": [],
            "placeholder": {}
        }))
        .unwrap();

        let identities = plan(&profile).get_host_key_identities().unwrap();
        assert_eq!(identities.len(), 1);

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}
