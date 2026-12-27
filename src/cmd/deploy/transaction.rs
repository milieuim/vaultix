use std::{
    fs::{self, File, Permissions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use eyre::{Context, ContextCompat, Result, bail};
use tempfile::{Builder, NamedTempFile, TempDir};

use crate::{
    profile::install::{Install, Target},
    util::{
        secbuf::{Plain, SecBuf},
        set_owner_group::set_owner_and_group,
    },
};

/// Dropping an uncommitted transaction removes its generation and pending files.
/// Hold the phase lock through cleanup so another deploy cannot reuse the number.
pub(super) struct Transaction<'a> {
    generation: TempDir,
    custom: Vec<StagedFile>,
    link: &'a Path,
    pending_link: NamedTempFile<()>,
    _lock: File,
}

impl<'a> Transaction<'a> {
    pub(super) fn begin(directory: &Path, link: &'a Path) -> Result<Self> {
        fs::create_dir_all(directory)?;
        let lock = File::open(directory)?;
        lock.lock().wrap_err("lock deployment phase")?;
        match fs::symlink_metadata(link) {
            Ok(meta) if !meta.is_symlink() => bail!("{} must be a symlink", link.display()),
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }

        let mut next = 0;
        for entry in fs::read_dir(directory)? {
            let name = entry?.file_name();
            let number = name
                .to_string_lossy()
                .parse::<usize>()
                .wrap_err("invalid generation number")?;
            next = next.max(
                number
                    .checked_add(1)
                    .wrap_err("generation number overflow")?,
            );
        }
        // The numeric directory is private until all files are ready. Creation must
        // be exclusive, even if another writer does not honor the phase lock.
        let generation = Builder::new()
            .prefix(&next.to_string())
            .rand_bytes(0)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(directory)?;
        let pending_link = Builder::new()
            .prefix(".vaultix-")
            .make_in(link.parent().wrap_err("missing link parent")?, |path| {
                symlink(generation.path(), path)
            })
            .wrap_err_with(|| format!("prepare symlink {}", link.display()))?;
        Ok(Self {
            generation,
            custom: Vec::new(),
            link,
            pending_link,
            _lock: lock,
        })
    }

    pub(super) fn stage(&mut self, install: &Install, plain: &SecBuf<Plain>) -> Result<()> {
        let dst = install.destination(self.generation.path());
        log::info!("install {} -> {}", install.name, dst.display());
        self.stage_file(install, plain, &dst)
            .wrap_err_with(|| format!("stage {} at {}", install.name, dst.display()))
    }

    fn stage_file(&mut self, install: &Install, plain: &SecBuf<Plain>, dst: &Path) -> Result<()> {
        let parent = dst.parent().wrap_err("missing file parent")?;
        if matches!(install.target, Target::Path(_)) {
            // A custom path must not modify this phase's active generation through
            // an alias. Check before creating any missing parent directories.
            let mut existing = parent;
            while !existing.try_exists()? {
                existing = existing.parent().wrap_err("missing ancestor")?;
            }
            let phase_dir = self
                .generation
                .path()
                .parent()
                .wrap_err("missing phase directory")?;
            if existing
                .canonicalize()?
                .starts_with(phase_dir.canonicalize()?)
            {
                bail!("custom path inside this deployment phase, set name instead");
            }
            match fs::symlink_metadata(dst) {
                Ok(meta) if !meta.is_file() => bail!("custom destination must be a regular file"),
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o751)
            .create(parent)?;
        // Resolve a cross-phase parent link just once for both staging and rename.
        let parent = parent.canonicalize()?;
        let destination = parent.join(dst.file_name().wrap_err("missing filename")?);
        // Keep the new file private even after assigning the requested ownership
        // and mode. A sibling directory also ensures rename stays on one filesystem.
        let directory = Builder::new()
            .prefix(".vaultix-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let mut file = File::create_new(directory.path().join("value"))?;
        file.write_all(plain.inner_ref())?;
        set_owner_and_group(&file, &install.owner, &install.group)?;
        log::trace!("apply file mode {:#o}", install.mode);
        file.set_permissions(Permissions::from_mode(install.mode))?;
        let staged = StagedFile {
            directory,
            destination,
        };
        match install.target {
            Target::Generation(_) => staged.publish()?,
            Target::Path(_) => self.custom.push(staged),
        }
        Ok(())
    }

    pub(super) fn commit(self) -> Result<()> {
        fs::set_permissions(self.generation.path(), Permissions::from_mode(0o751))?;
        // Each custom rename is atomic, but there is no multi-filesystem rollback.
        for file in self.custom {
            file.publish()?;
        }
        self.pending_link
            .persist(self.link)
            .map_err(|e| e.error)
            .wrap_err_with(|| format!("publish symlink {}", self.link.display()))?;
        // No fallible work after publication.
        let _ = self.generation.keep();
        Ok(())
    }
}

struct StagedFile {
    directory: TempDir,
    destination: PathBuf,
}

impl StagedFile {
    fn publish(self) -> Result<()> {
        fs::rename(self.directory.path().join("value"), &self.destination)
            .wrap_err_with(|| format!("publish {}", self.destination.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore)]
    fn failed_link_rename_preserves_the_active_generation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let directory = root.path().join("normal");
        let link = root.path().join("current");
        Transaction::begin(&directory, &link)?.commit()?;
        let old = fs::read_link(&link)?;
        let transaction = Transaction::begin(&directory, &link)?;
        // Make the final rename fail after successfully preparing its destination.
        fs::remove_file(transaction.pending_link.path())?;
        let error = transaction.commit().unwrap_err();
        assert!(error.to_string().contains("publish symlink"));
        assert_eq!(fs::read_link(&link)?, old);
        assert!(old.is_dir());
        assert_eq!(fs::read_dir(&directory)?.count(), 1);
        Ok(())
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn failed_custom_publish_stops_before_link_switch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let directory = root.path().join("normal");
        let link = root.path().join("current");
        Transaction::begin(&directory, &link)?.commit()?;
        let old = fs::read_link(&link)?;
        let mut transaction = Transaction::begin(&directory, &link)?;
        for name in ["first", "second", "last"] {
            let destination = root.path().join(name);
            fs::write(&destination, "old")?;
            let directory = tempfile::tempdir_in(root.path())?;
            if name != "second" {
                fs::write(directory.path().join("value"), "new")?;
            }
            transaction.custom.push(StagedFile {
                directory,
                destination,
            });
        }
        assert!(transaction.commit().is_err());
        assert_eq!(fs::read_link(&link)?, old);
        assert_eq!(fs::read_dir(&directory)?.count(), 1);
        for (name, expected) in [("first", "new"), ("second", "old"), ("last", "old")] {
            assert_eq!(fs::read_to_string(root.path().join(name))?, expected);
        }
        Ok(())
    }
}
