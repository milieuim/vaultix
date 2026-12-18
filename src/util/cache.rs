//! Host ciphertext files shared by renc, check and plan.

use std::{fs, io, io::Write, os::unix::fs::PermissionsExt, path::Path};

use eyre::{Context, ContextCompat, Result, bail};
use tempfile::Builder;

fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).wrap_err_with(|| format!("inspect cache file {} failed", path.display())),
    }
}

pub(crate) fn is_usable_cache_file(path: &Path) -> Result<bool> {
    Ok(metadata(path)?.is_some_and(|meta| meta.is_file() && meta.len() > 0))
}

/// Publish one complete ciphertext at a time. A failed write leaves the target intact.
pub(crate) fn write_cache(path: &Path, ciphertext: &[u8]) -> Result<()> {
    let parent = path.parent().wrap_err("cache file has no parent")?;
    fs::create_dir_all(parent).wrap_err("create host cache directory failed")?;
    let existing = metadata(path)?;
    if existing.as_ref().is_some_and(fs::Metadata::is_dir) {
        bail!("cache file is a directory: {}", path.display());
    }

    let mut builder = Builder::new();
    let permissions = existing
        .filter(fs::Metadata::is_file)
        .map(|meta| meta.permissions());
    if permissions.is_none() {
        // Match File::create for new files, including the process umask.
        builder.permissions(fs::Permissions::from_mode(0o666));
    }
    let mut temp = builder.tempfile_in(parent)?;
    temp.write_all(ciphertext)?;
    if let Some(permissions) = permissions {
        temp.as_file().set_permissions(permissions)?;
    }
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
