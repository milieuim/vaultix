//! Where and how a secret or a template is installed.

use std::path::{Component, Path, PathBuf};

use eyre::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::parser::parse_permissions_str;

/// Installation settings that secrets and templates share, as the NixOS module writes them.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct InstallSpec {
    pub name: String,
    pub path: String,
    pub mode: String,
    pub owner: String,
    pub group: String,
}

/// Where a file is written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Target {
    /// This path relative to the new generation directory. The directory of the phase,
    /// such as `/run/vaultix`, links to that generation.
    Generation(PathBuf),
    /// This path, which the user set with `path`.
    Path(PathBuf),
}

/// An installation step, checked before anything is decrypted or written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub name: String,
    pub target: Target,
    pub mode: u32,
    pub owner: String,
    pub group: String,
}

impl InstallSpec {
    /// `phase_dir` is the directory that links to the generation of the phase.
    /// Users and groups are looked up only when the file is written.
    pub fn plan(&self, phase_dir: &Path) -> Result<Install> {
        let mode = parse_permissions_str(&self.mode).wrap_err_with(|| {
            format!(
                "invalid mode `{}`: use an octal mode such as `0400`",
                self.mode
            )
        })?;
        // Paths are compared by component, so `/run/vaultix//a` is the default path of `a`.
        let default_path = phase_dir.join(&self.name);
        let path = Path::new(&self.path);
        let target = if path == default_path {
            Target::Generation(PathBuf::from(&self.name))
        } else {
            Target::Path(path.to_path_buf())
        };
        Ok(Install {
            name: self.name.clone(),
            target,
            mode,
            owner: self.owner.clone(),
            group: self.group.clone(),
        })
    }
}

impl Install {
    pub fn validate(&self, link: &Path) -> Result<()> {
        if self.mode > 0o7777 {
            bail!("invalid mode {:#o} for `{}`", self.mode, self.name);
        }
        match &self.target {
            Target::Generation(path) => {
                if path.file_name().is_none()
                    || !path.components().all(|c| matches!(c, Component::Normal(_)))
                {
                    bail!("invalid generation path {}", path.display());
                }
            }
            Target::Path(path) => {
                if !path.is_absolute()
                    || path.file_name().is_none()
                    || path.components().any(|c| c == Component::ParentDir)
                {
                    bail!("invalid custom path {}", path.display());
                }
                if path.starts_with(link) {
                    bail!(
                        "custom path {} inside the active link, set name instead",
                        path.display()
                    );
                }
            }
        }
        Ok(())
    }

    pub fn destination(&self, generation_dir: &Path) -> PathBuf {
        match &self.target {
            Target::Generation(path) => generation_dir.join(path),
            Target::Path(path) => path.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, path: &str, mode: &str) -> InstallSpec {
        InstallSpec {
            name: name.to_owned(),
            path: path.to_owned(),
            mode: mode.to_owned(),
            owner: "alice".to_owned(),
            group: "users".to_owned(),
        }
    }

    #[test]
    fn default_path_is_installed_in_the_generation() {
        let generation = Path::new("/run/vaultix.d/normal/3");
        for (name, path) in [
            ("token", "/run/vaultix/token"),
            ("token", "/run/vaultix//token"),
            ("dir/token", "/run/vaultix/dir/token"),
        ] {
            let spec = spec(name, path, "0640");
            let install = spec.plan(Path::new("/run/vaultix")).unwrap();
            assert_eq!(install.target, Target::Generation(PathBuf::from(name)));
            assert_eq!(install.destination(generation), generation.join(name));
            assert_eq!(install.mode, 0o640);
            assert_eq!((&*install.owner, &*install.group), ("alice", "users"));
        }
    }

    #[test]
    fn other_paths_are_installed_where_the_user_set_them() {
        let generation = Path::new("/run/vaultix.d/normal/3");
        for path in [
            "/etc/app/token",
            // The default directory of the other phase.
            "/run/vaultix-for-user/token",
            "/run/vaultix/token/inside",
        ] {
            let spec = spec("token", path, "400");
            let install = spec.plan(Path::new("/run/vaultix")).unwrap();
            assert_eq!(install.target, Target::Path(PathBuf::from(path)));
            assert_eq!(install.destination(generation), Path::new(path));
            assert_eq!(install.mode, 0o400);
        }
    }

    #[test]
    fn invalid_mode_is_rejected_before_installation() {
        let error = spec("token", "/run/vaultix/token", "u=r")
            .plan(Path::new("/run/vaultix"))
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("invalid mode `u=r`"),
            "{error:#}"
        );
    }
}
