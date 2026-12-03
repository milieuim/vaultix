//! Warnings about keys that are not post-quantum. They follow rage 0.13.

use std::{cell::Cell, collections::HashSet, fmt::Display};

use age::Recipient;
use age_core::format::{FileKey, Stanza};
use log::warn;

/// The page that explains how to move to post-quantum keys.
pub const MIGRATION_GUIDE: &str = "https://milieuim.github.io/vaultix/pq-migration.html";

/// rage 0.13 hides its post-quantum warnings when this variable has this value.
const SILENCE_VARIABLE: &str = "AGE_PQC_WARNINGS";
const SILENCE_VALUE: &str = "SILENCE_I_KNOW_ITS_NOT_SAFE";

/// Logs that `subject` is encrypted to a key that is not post-quantum.
pub fn warn_not_post_quantum(subject: impl Display) {
    if std::env::var(SILENCE_VARIABLE).as_deref() == Ok(SILENCE_VALUE) {
        return;
    }
    warn!(
        "{subject} is encrypted to a key that is not post-quantum. A future quantum computer \
         could decrypt it. See {MIGRATION_GUIDE}. To hide this warning, set \
         {SILENCE_VARIABLE}={SILENCE_VALUE}."
    );
}

/// Passes a recipient through and records when its stanzas lack the `postquantum` label.
/// age sets this label for post-quantum keys, including keys from plugins.
pub struct LabelCheck<'a> {
    pub recipient: &'a dyn Recipient,
    pub classic: &'a Cell<bool>,
}

impl Recipient for LabelCheck<'_> {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let (stanzas, labels) = self.recipient.wrap_file_key(file_key)?;
        if !labels.contains("postquantum") {
            self.classic.set(true);
        }
        Ok((stanzas, labels))
    }
}
