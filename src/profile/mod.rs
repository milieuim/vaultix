pub mod install;
pub mod manifest;
pub mod placeholder;
pub mod template;

use eyre::{Context, Result};
use install::InstallSpec;
use lib::plan::{HostInput, cache_key};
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
    #[serde(flatten)]
    pub install: InstallSpec,
    pub insert: InsertSet,
    pub clean_placeholder: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone, Eq, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub content: String,
    pub trim: bool,
    #[serde(flatten)]
    pub install: InstallSpec,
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

    /// Resolve only requested bindings. Both phases and all aliases of a source
    /// share its cache path without keeping the source bytes in memory.
    pub fn ciphertext_resolver(&self) -> impl FnMut(&str) -> Result<PathBuf> + '_ {
        let mut paths = HashMap::<&str, PathBuf>::new();
        move |id| {
            let file = self.secrets[id].file.as_str();
            if let Some(path) = paths.get(file) {
                return Ok(path.clone());
            }
            let bytes = fs::read(file).wrap_err_with(|| format!("read source {file} failed"))?;
            let key = cache_key(&bytes, &self.settings.host_pubkey);
            let path = PathBuf::from(&self.settings.cache_in_store).join(key.to_string());
            paths.insert(file, path.clone());
            Ok(path)
        }
    }
}
