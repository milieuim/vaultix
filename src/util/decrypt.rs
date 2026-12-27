use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::Path,
    rc::Rc,
};

use age::Identity;
use eyre::{Context, Result};

use super::secbuf::{Plain, SecBuf, decrypt_with_identities};
use crate::profile::manifest::Value;

/// Decrypts each host ciphertext once. Values with transformations get a private
/// buffer; unmodified values share the original plaintext on this thread.
pub fn decrypt_values<'a>(
    values: &'a BTreeMap<String, Value>,
    identities: &[Box<dyn Identity>],
) -> Result<BTreeMap<&'a str, Rc<SecBuf<Plain>>>> {
    let mut sources = HashMap::<&Path, Rc<SecBuf<Plain>>>::new();
    let mut decrypted = BTreeMap::new();
    for (id, value) in values {
        let raw = if let Some(raw) = sources.get(value.ciphertext.as_path()) {
            raw.clone()
        } else {
            let ciphertext = fs::read(&value.ciphertext)
                .wrap_err_with(|| format!("read {} failed", value.ciphertext.display()))?;
            let plaintext = decrypt_with_identities(
                &ciphertext,
                identities.iter().map(|identity| identity.as_ref()),
            )
            .wrap_err_with(|| format!("decrypt {} failed", value.ciphertext.display()))?;
            let raw = Rc::new(plaintext);
            sources.insert(&value.ciphertext, raw.clone());
            raw
        };
        let plaintext = if !value.insert.0.is_empty() || value.clean_placeholder {
            Rc::new(
                raw.with_inserts(&value.insert, value.clean_placeholder)
                    .wrap_err_with(|| format!("transform value {id}"))?,
            )
        } else {
            raw
        };
        decrypted.insert(id.as_str(), plaintext);
    }
    Ok(decrypted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::InsertSet;
    use serde_json::json;
    use std::{
        io::Write,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn values_share_raw_plaintext_but_keep_transformations_independent() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = TempDir(std::env::temp_dir().join(format!(
            "vaultix-bindings-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        #[expect(deprecated)]
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let placeholder = "a".repeat(64);
        let original = format!("value={{{{ {placeholder} }}}}");
        let path = directory.0.join("host.age");
        let mut ciphertext = Vec::new();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(original.as_bytes()).unwrap();
        writer.finish().unwrap();
        fs::write(&path, &ciphertext).unwrap();
        let value = |replacement: Option<&str>| -> Value {
            let mut insert = serde_json::Map::new();
            if let Some(replacement) = replacement {
                insert.insert(
                    placeholder.clone(),
                    json!({ "content": replacement, "order": 0 }),
                );
            }
            Value {
                ciphertext: path.clone(),
                insert: serde_json::from_value::<InsertSet>(insert.into()).unwrap(),
                clean_placeholder: false,
            }
        };
        let bindings = BTreeMap::from([
            ("raw-a".to_owned(), value(None)),
            ("raw-b".to_owned(), value(None)),
            ("first".to_owned(), value(Some("first"))),
            ("second".to_owned(), value(Some("second"))),
        ]);
        #[expect(deprecated)]
        let other_identity = age::x25519::Identity::generate();
        let mut identities: [Box<dyn Identity>; 2] = [Box::new(other_identity), Box::new(identity)];
        let values = decrypt_values(&bindings, &identities).unwrap();
        assert!(Rc::ptr_eq(&values["raw-a"], &values["raw-b"]));
        assert_eq!(values["raw-a"].inner_ref(), original.as_bytes());
        assert_eq!(values["first"].inner_ref(), b"value=first");
        assert_eq!(values["second"].inner_ref(), b"value=second");
        assert!(!Rc::ptr_eq(&values["first"], &values["second"]));

        // Change one base64 character of the header MAC so the header still parses.
        let prefix = b"\n--- ";
        let mac = ciphertext
            .windows(prefix.len())
            .position(|w| w == prefix)
            .expect("age header MAC")
            + prefix.len();
        ciphertext[mac] = if ciphertext[mac] == b'A' { b'B' } else { b'A' };
        fs::write(&path, ciphertext).unwrap();

        // A later non-matching identity must not hide the matching identity's MAC error.
        identities.reverse();
        let error = decrypt_values(&bindings, &identities).unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<age::DecryptError>(),
                Some(age::DecryptError::InvalidMac)
            ),
            "{error:?}"
        );
    }
}
