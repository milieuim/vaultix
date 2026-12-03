use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    iter,
    path::PathBuf,
};

use crate::util::{
    pqc,
    secbuf::{AgeEnc, Encrypted, Plain, SecBuf},
    secmap::{GetSec, SecPath},
};
use crate::{
    parser::{
        identity::{ParsedIdentity, RawIdentity},
        recipient::RecipString,
    },
    util::secmap::InRepo,
};

use crate::util::secbuf::Decryptable;
use age::{EncryptError, Recipient};
use eyre::{Context, ContextCompat, bail, eyre};
use log::info;
use nom::AsBytes;

use super::EditSubCmd;

pub fn edit(arg: EditSubCmd) -> eyre::Result<()> {
    let EditSubCmd {
        file,
        identity,
        recipient,
    } = arg;

    match std::fs::exists(&file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            info!("path doesn't exist, creating new one")
        }
        Err(e) => bail!(e),
        _ => (),
    }

    let id_parsed: ParsedIdentity = identity
        .with_context(|| eyre!("must provide identity to decrypt content"))
        .and_then(|i| RawIdentity::from(i).try_into())?;

    let recips: Vec<Box<dyn Recipient + Send>> = recipient
        .into_iter()
        .map(|recipient| {
            let summary = recipient_summary(&recipient);
            RecipString::from(recipient).try_into().wrap_err_with(|| {
                format!("Invalid recipient `{summary}` in `vaultix.extraRecipients`")
            })
        })
        .chain(iter::once(Ok(id_parsed.recipient)))
        .collect::<eyre::Result<_>>()?;

    // Check the recipients before the editor opens, so that an incompatible set does not
    // discard the edits.
    if recips.len() > 1 {
        encrypt_content(Vec::new(), &recips)?;
    }

    let encrypt_and_warn = |content: Vec<u8>| -> eyre::Result<Vec<u8>> {
        let encrypted = encrypt_content(content, &recips)?;
        if !encrypted.post_quantum {
            pqc::warn_not_post_quantum(&file);
        }
        Ok(encrypted.ciphertext.inner())
    };

    if PathBuf::from(&file).exists() {
        let buf = SecPath::<String, InRepo>::new(file.clone())
            .read_buffer()
            .map(SecBuf::<AgeEnc>::from)?
            .decrypt(id_parsed.identity.as_ref())?
            .inner();
        let decrypted_with_other_key = id_parsed.decrypted_with_other_key.get();
        let pre_hash = blake3::hash(buf.as_slice());

        let edited_buf_encrypted = {
            let edited = edit::edit(buf)?;

            if blake3::hash(edited.as_bytes()) == pre_hash {
                if !decrypted_with_other_key {
                    info!("file unchange");
                    return Ok(());
                }
                // An older key in the identity file opened the file, for example during a
                // move to post-quantum keys. Save it for the current keys.
                info!(
                    "{file} is unchanged, but an older key in the identity file decrypted it. \
                     Re-encrypting it to the current keys."
                );
            }

            encrypt_and_warn(edited.into_bytes())?
        };
        let mut file = OpenOptions::new().write(true).truncate(true).open(&file)?;

        file.write_all(edited_buf_encrypted.as_bytes())?;
        return Ok(());
    }

    let edited_buf_encrypted = {
        let edited = edit::edit(vec![])?;
        encrypt_and_warn(edited.into_bytes())?
    };

    let mut target_file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(file)?;

    target_file
        .write_all(&edited_buf_encrypted)
        .wrap_err_with(|| eyre!("write renc file error"))?;

    info!("edited file written");

    Ok(())
}

/// Long post-quantum keys would flood the error message.
fn recipient_summary(recipient: &str) -> String {
    let recipient = recipient.trim();
    if recipient.chars().count() > 40 {
        format!("{}…", recipient.chars().take(32).collect::<String>())
    } else {
        recipient.to_owned()
    }
}

fn encrypt_content(
    content: Vec<u8>,
    recipients: &[Box<dyn Recipient + Send>],
) -> eyre::Result<Encrypted> {
    SecBuf::<Plain>::new(content)
        .encrypt(recipients.iter().map(|recipient| recipient.as_ref()))
        .map_err(|error| {
            let hint = match error.downcast_ref::<EncryptError>() {
                Some(EncryptError::IncompatibleRecipients { l_labels, r_labels })
                    if l_labels.contains("postquantum") != r_labels.contains("postquantum") =>
                {
                    "Cannot combine post-quantum and non-post-quantum recipients in one .age file. \
                     Use all post-quantum or all non-post-quantum recipients in \
                     `vaultix.identity` and `vaultix.extraRecipients`."
                }
                Some(EncryptError::IncompatibleRecipients { .. }) => {
                    "Use keys with compatible age recipient labels in \
                     `vaultix.identity` and `vaultix.extraRecipients`."
                }
                _ => return error,
            };
            error.wrap_err(hint)
        })
}

#[cfg(test)]
mod tests {
    use super::{EditSubCmd, EncryptError, Recipient, edit, encrypt_content};
    use crate::util::secbuf::{AgeEnc, Decryptable, Plain, SecBuf};
    use age::secrecy::ExposeSecret;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        sync::{Mutex, MutexGuard},
    };

    /// Tests that set the editor run one at a time.
    static EDITOR: Mutex<()> = Mutex::new(());

    /// Makes `edit` run a shell script as the editor until the guard is dropped.
    fn use_editor(dir: &Path, script: &str) -> MutexGuard<'static, ()> {
        let guard = EDITOR
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let editor = dir.join("editor.sh");
        fs::write(&editor, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o700)).unwrap();
        unsafe {
            std::env::set_var("VISUAL", &editor);
            std::env::set_var("EDITOR", &editor);
        }
        guard
    }

    /// Returns a new directory and the path of a post-quantum identity file in it.
    fn identity_fixture(name: &str) -> (PathBuf, String) {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaultix_edit_{name}_{epoch}"));
        fs::create_dir_all(&dir).unwrap();
        let identity = dir.join("identity.txt");
        let key = age::pq::Identity::generate();
        fs::write(&identity, key.to_string().expose_secret()).unwrap();
        let identity = identity.to_string_lossy().into_owned();
        (dir, identity)
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn edit_reports_invalid_recipient() {
        let (dir, identity) = identity_fixture("invalid_recipient");
        let target = dir.join("new.age");
        let error = edit(EditSubCmd {
            file: target.to_string_lossy().into_owned(),
            identity: Some(identity),
            recipient: vec!["age1notarecipient".to_owned()],
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("Invalid recipient `age1notarecipient`"),
            "{error}"
        );
        assert!(!target.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn edit_checks_recipients_before_opening_editor() {
        let (dir, identity) = identity_fixture("recipient_check");
        let marker = dir.join("editor-opened");
        let _editor = use_editor(&dir, &format!("touch '{}'", marker.display()));
        #[expect(deprecated)]
        let legacy = age::x25519::Identity::generate().to_public().to_string();
        let target = dir.join("new.age");

        let error = edit(EditSubCmd {
            file: target.to_string_lossy().into_owned(),
            identity: Some(identity),
            recipient: vec![legacy],
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("Cannot combine post-quantum"), "{error}");
        assert!(
            !marker.exists(),
            "the editor opened before the recipient check"
        );
        assert!(!target.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn edit_reencrypts_unchanged_file_opened_with_older_key() {
        let (dir, _) = identity_fixture("older_key");
        let pq = age::pq::Identity::generate();
        #[expect(deprecated)]
        let classic = age::x25519::Identity::generate();
        let identity = dir.join("pq-then-classic.txt");
        fs::write(
            &identity,
            format!(
                "{}\n{}\n",
                pq.to_string().expose_secret(),
                classic.to_string().expose_secret()
            ),
        )
        .unwrap();
        let _editor = use_editor(&dir, "exit 0");
        let encrypt = |recipient: &(dyn Recipient + Send)| {
            SecBuf::<Plain>::new(b"test secret".to_vec())
                .encrypt(std::iter::once(recipient))
                .unwrap()
                .ciphertext
                .inner()
        };
        let edit_unchanged = |file: &Path| {
            edit(EditSubCmd {
                file: file.to_string_lossy().into_owned(),
                identity: Some(identity.to_string_lossy().into_owned()),
                recipient: vec![],
            })
            .unwrap()
        };

        // The first key already opens this file, so `edit` leaves it alone.
        let current = dir.join("current.age");
        let current_bytes = encrypt(&pq.to_public());
        fs::write(&current, &current_bytes).unwrap();
        edit_unchanged(&current);
        assert_eq!(fs::read(&current).unwrap(), current_bytes);

        // Only the older key opens this file, so `edit` saves it for the first key.
        let older = dir.join("older.age");
        fs::write(&older, encrypt(&classic.to_public())).unwrap();
        edit_unchanged(&older);
        let rewritten = SecBuf::<AgeEnc>::new(fs::read(&older).unwrap());
        assert_eq!(rewritten.decrypt(&pq).unwrap().inner(), b"test secret");
        assert!(rewritten.decrypt(&classic).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn edit_explains_post_quantum_recipient_mismatch() {
        let pq = age::pq::Identity::generate().to_public();
        #[expect(deprecated)]
        let legacy = age::x25519::Identity::generate().to_public();
        let mut recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(pq), Box::new(legacy)];

        for _ in 0..2 {
            let error = encrypt_content(b"test secret".to_vec(), &recipients).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("post-quantum and non-post-quantum recipients"));
            assert!(message.contains("vaultix.identity"));
            assert!(message.contains("vaultix.extraRecipients"));
            assert!(matches!(
                error.downcast_ref::<EncryptError>(),
                Some(EncryptError::IncompatibleRecipients { .. })
            ));
            recipients.reverse();
        }
    }
}
