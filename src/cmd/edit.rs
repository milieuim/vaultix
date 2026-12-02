use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    iter,
    path::PathBuf,
};

use crate::util::{
    secbuf::{AgeEnc, Plain, SecBuf},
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
        .map(|s| {
            TryInto::<Box<dyn Recipient + Send>>::try_into(RecipString::from(s)).expect("convert")
        })
        .chain::<std::iter::Once<Box<dyn Recipient + Send>>>(iter::once(id_parsed.recipient))
        .collect();

    if PathBuf::from(&file).exists() {
        let buf = SecPath::<String, InRepo>::new(file.clone())
            .read_buffer()
            .map(SecBuf::<AgeEnc>::from)?
            .decrypt(id_parsed.identity.as_ref())?
            .inner();
        let pre_hash = blake3::hash(buf.as_slice());

        let edited_buf_encrypted = {
            let edited = edit::edit(buf)?;

            if blake3::hash(edited.as_bytes()) == pre_hash {
                info!("file unchange");
                return Ok(());
            }

            encrypt_content(edited.into_bytes(), &recips)?
        };
        let mut file = OpenOptions::new().write(true).truncate(true).open(&file)?;

        file.write_all(edited_buf_encrypted.as_bytes())?;
        return Ok(());
    }

    let edited_buf_encrypted = {
        let edited = edit::edit(vec![])?;
        encrypt_content(edited.into_bytes(), &recips)?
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

fn encrypt_content(
    content: Vec<u8>,
    recipients: &[Box<dyn Recipient + Send>],
) -> eyre::Result<Vec<u8>> {
    SecBuf::<Plain>::new(content)
        .encrypt(recipients.iter().map(|recipient| recipient.as_ref()))
        .map(SecBuf::inner)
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
    use super::{EncryptError, Recipient, encrypt_content};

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
