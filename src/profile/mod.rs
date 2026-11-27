pub mod manifest;
pub mod phase;
pub mod placeholder;
pub mod template;

use eyre::Result;
use lib::plan::{HostInput, Sources, cache_key};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs, path::PathBuf};

pub type SecretSet = HashMap<String, Secret>;
pub type TemplateSet = HashMap<String, Template>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub settings: Settings,
    pub secrets: SecretSet,
    pub templates: TemplateSet,
    pub before_userborn: Vec<String>,
    pub placeholder: PlaceHolderSet,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlaceHolderSet(pub HashMap<String, String>);

#[derive(Debug, Deserialize, Serialize, PartialEq, Clone, Eq)]
pub struct InsertSet(pub HashMap<String, Insert>);

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Secret {
    pub id: String,
    pub file: String,
    pub group: String,
    pub mode: String,
    pub name: String,
    pub owner: String,
    pub path: String,
    pub insert: InsertSet,
    pub clean_placeholder: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone, Eq, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub name: String,
    pub content: String,
    pub trim: bool,
    pub group: String,
    pub mode: String,
    pub owner: String,
    pub path: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, Eq, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Insert {
    pub order: u32,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub decrypted_dir: String,
    pub decrypted_dir_for_user: String,
    pub decrypted_mount_point: String,
    pub host_identifier: String,
    pub host_pubkey: String,
    pub host_keys: Vec<HostKey>,
    pub cache_in_store: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostKey {
    pub path: String,
    #[serde(default = "default_host_key_type")]
    pub r#type: String,
}

fn default_host_key_type() -> String {
    "age".to_string()
}

pub struct CachedSecret<'a> {
    pub binding: &'a str,
    pub secret: &'a Secret,
    pub ciphertext: PathBuf,
}

impl Profile {
    pub fn source_input(&self) -> HostInput<'_> {
        HostInput {
            id: &self.settings.host_identifier,
            recipient: &self.settings.host_pubkey,
            sources: self
                .secrets
                .values()
                .map(|secret| secret.file.as_str())
                .collect(),
        }
    }

    /// Adapt the legacy profile to explicit host-ciphertext bindings. Source
    /// bytes are only needed while resolving paths, never as deployment keys.
    pub fn cached_secrets(&self) -> Result<Vec<CachedSecret<'_>>> {
        let sources = Sources::read(&[self.source_input()], |path| Ok(fs::read(path)?))?;
        let mut bindings = self.secrets.iter().collect::<Vec<_>>();
        bindings.sort_by_key(|(id, _)| *id);
        bindings
            .into_iter()
            .map(|(binding, secret)| {
                let source = sources.get(sources.id(&secret.file)?)?;
                let key = cache_key(&source.ciphertext, &self.settings.host_pubkey);
                Ok(CachedSecret {
                    binding,
                    secret,
                    ciphertext: PathBuf::from(&self.settings.cache_in_store).join(key.to_string()),
                })
            })
            .collect()
    }
}

pub trait DeployFactor {
    fn mode(&self) -> &String;
    fn owner(&self) -> &String;
    fn name(&self) -> &String;
    fn group(&self) -> &String;
    fn path(&self) -> &String;
}

macro_rules! impl_deploy_factor {
    ($type:ty, [ $($field:ident),+ $(,)? ]) => {
        impl DeployFactor for $type {
            $(
                fn $field(&self) -> &String {
                    &self.$field
                }
            )+
        }
    };
}

impl_deploy_factor!(&Secret, [mode, owner, name, group, path]);

impl_deploy_factor!(&Template, [mode, owner, name, group, path]);
