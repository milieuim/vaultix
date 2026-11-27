use eyre::{Context, Result, eyre};
use log::debug;

use crate::profile::Profile;

pub fn check(profiles: &[Profile]) -> Result<()> {
    let [profile] = profiles else {
        return Err(eyre!("check must provide one single profile"));
    };
    for binding in profile.cached_secrets()? {
        let path = binding.ciphertext;
        debug!("checking in-store path: {}", path.display());
        if !path.exists() {
            return Err(eyre!(
                "See https://milieuim.github.io/vaultix/nix-apps.html#renc"
            ))
            .wrap_err("Please run renc and add new production to git")
            .wrap_err("Forget adding it to git?")
            .wrap_err_with(|| format!("secrets haven't been re-encrypted: {}", path.display()));
        }
    }
    Ok(())
}
