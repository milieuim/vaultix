use eyre::{Context, Result, eyre};
use log::debug;

use crate::profile::Profile;

pub fn check(profiles: &[Profile]) -> Result<()> {
    let [profile] = profiles else {
        return Err(eyre!("check must provide one single profile"));
    };
    let mut resolve = profile.ciphertext_resolver();
    let mut ids = profile.secrets.keys().collect::<Vec<_>>();
    ids.sort_unstable();
    for id in ids {
        let path = resolve(id)?;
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
