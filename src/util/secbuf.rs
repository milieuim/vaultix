use std::{fmt, io::Read, iter, marker::PhantomData, mem};

use age::{Identity, Recipient};
use eyre::{Context, Result};
use log::debug;
use zeroize::{Zeroize, Zeroizing};

use crate::parser::extract_all_hashes;
use crate::profile::InsertSet;

pub struct AgeEnc;
pub struct HostEnc;
pub struct Plain;

pub struct SecBuf<T> {
    buf: Vec<u8>,
    _marker: PhantomData<T>,
}

impl<T> fmt::Debug for SecBuf<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecBuf([REDACTED])")
    }
}

impl<T> Drop for SecBuf<T> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl<T> SecBuf<T> {
    pub fn new(buf: Vec<u8>) -> Self {
        Self {
            buf,
            _marker: PhantomData,
        }
    }

    pub fn inner_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl SecBuf<HostEnc> {
    pub fn into_ciphertext(mut self) -> Vec<u8> {
        mem::take(&mut self.buf)
    }
}

pub trait Decryptable {
    fn decrypt(&self, ident: &dyn Identity) -> Result<SecBuf<Plain>>;
}

pub fn decrypt_ciphertext(buffer: &[u8], ident: &dyn Identity) -> Result<SecBuf<Plain>> {
    decrypt_with_identities(buffer, iter::once(ident))
}

pub fn decrypt_with_identities<'a>(
    buffer: &[u8],
    identities: impl Iterator<Item = &'a dyn Identity>,
) -> Result<SecBuf<Plain>> {
    let decryptor = age::Decryptor::new(buffer)?;
    // Protect partially decrypted bytes on read errors too.
    let mut plaintext = SecBuf::new(Vec::with_capacity(buffer.len()));
    let mut reader = decryptor.decrypt(identities)?;
    let bytes_read = reader.read_to_end(&mut plaintext.buf)?;
    debug!("decrypted secret {} bytes", bytes_read);
    Ok(plaintext)
}

macro_rules! impl_decryptable {
    ($type:ty) => {
        impl Decryptable for $type {
            fn decrypt(&self, ident: &dyn Identity) -> Result<SecBuf<Plain>> {
                decrypt_ciphertext(self.inner_ref(), ident)
            }
        }
    };
}

impl_decryptable!(SecBuf<HostEnc>);
impl_decryptable!(SecBuf<AgeEnc>);

impl<T> From<Vec<u8>> for SecBuf<T> {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl SecBuf<AgeEnc> {
    #[cfg(test)]
    pub fn renc<'a>(
        &self,
        ident: &dyn Identity,
        recips: impl Iterator<Item = &'a (dyn Recipient + Send)>,
    ) -> Result<SecBuf<HostEnc>> {
        self.decrypt(ident)
            .and_then(|d| d.encrypt(recips))
            .map(|encrypted| encrypted.ciphertext)
    }
}

#[derive(Debug)]
pub struct Encrypted {
    pub ciphertext: SecBuf<HostEnc>,
    /// Every recipient set the `postquantum` label.
    pub post_quantum: bool,
}

impl SecBuf<Plain> {
    pub fn from_text(mut text: Zeroizing<String>) -> Self {
        Self::new(mem::take(&mut *text).into_bytes())
    }

    /// encrypt with host pub key, ssh key
    pub fn encrypt<'a>(
        &self,
        recips: impl Iterator<Item = &'a (dyn Recipient + Send)>,
    ) -> Result<Encrypted> {
        let classic = std::cell::Cell::new(false);
        let recips: Vec<_> = recips
            .map(|recipient| super::pqc::LabelCheck {
                recipient,
                classic: &classic,
            })
            .collect();
        let encryptor =
            age::Encryptor::with_recipients(recips.iter().map(|r| r as &dyn Recipient))?;

        let buf = self.inner_ref();
        let mut enc_content = vec![];

        let mut writer = encryptor.wrap_output(&mut enc_content)?;

        use std::io::Write;
        writer.write_all(buf)?;
        writer.finish()?;
        Ok(Encrypted {
            ciphertext: SecBuf::new(enc_content),
            post_quantum: !classic.get(),
        })
    }

    pub fn with_inserts(&self, inserts: &InsertSet, clean: bool) -> Result<Self> {
        let text =
            std::str::from_utf8(self.inner_ref()).wrap_err("insert requires UTF-8 plaintext")?;
        let mut hashes = Vec::new();
        extract_all_hashes(text, &mut hashes);
        let mut ordered: Vec<_> = inserts.0.iter().collect();
        ordered.sort_by_key(|(_, value)| value.order);

        let mut rendered = Zeroizing::new(text.to_owned());
        for (key, value) in ordered {
            if hashes.contains(&key.as_str()) {
                let placeholder = format!("{{{{ {key} }}}}");
                rendered = Zeroizing::new(rendered.replace(&placeholder, &value.content));
                hashes.retain(|&hash| hash != key);
            } else {
                log::error!(
                    "corresponding content of existing placeholder not found in `insert`: {key}"
                );
            }
        }
        if clean {
            for hash in hashes {
                let placeholder = format!("{{{{ {hash} }}}}");
                rendered = Zeroizing::new(rendered.replace(&placeholder, ""));
            }
        }
        Ok(Self::from_text(rendered))
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Write, str::FromStr};

    use nom::AsBytes;

    use super::*;

    #[test]
    fn plaintext_is_redacted_even_on_invalid_utf8() {
        let plain = SecBuf::<Plain>::new(b"secret\xff".to_vec());
        assert_eq!(format!("{plain:?}"), "SecBuf([REDACTED])");
        let error = plain
            .with_inserts(&InsertSet(Default::default()), true)
            .unwrap_err();
        assert!(error.to_string().contains("UTF-8"));
        assert!(!format!("{error:?}").contains("secret"));
    }

    #[test]
    fn test_renc_with_x25519() {
        #[expect(deprecated)]
        let key = age::x25519::Identity::generate();
        let pubkey = key.to_public();

        let recipient_str = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";
        #[expect(deprecated)]
        let recipient = age::x25519::Recipient::from_str(recipient_str).unwrap();

        test_renc_impl(key, pubkey, recipient);
    }

    #[test]
    fn test_renc_with_pq() {
        let key = age::pq::Identity::generate();
        let pubkey = key.to_public();

        let recipient_str = &age::pq::Identity::generate().to_public().to_string();
        let recipient = age::pq::Recipient::from_str(recipient_str).unwrap();

        test_renc_impl(key, pubkey, recipient);
    }

    fn test_renc_impl<I, R>(key: I, pubkey: R, recipient: R)
    where
        I: Identity,
        R: Recipient + Send,
    {
        let plaintext = b"Hello world!";

        // Encrypt the plaintext to a ciphertext...
        let encrypted = {
            let encryptor = age::Encryptor::with_recipients(iter::once(&pubkey as _))
                .expect("we provided a recipient");

            let mut encrypted = vec![];
            let mut writer = encryptor.wrap_output(&mut encrypted).expect("test");
            writer.write_all(plaintext).expect("test");
            writer.finish().expect("test");

            encrypted
        };

        // 0x01
        let buf = SecBuf::<AgeEnc>::new(encrypted);
        let boxed_key: Box<dyn Identity> = Box::new(key);
        let recipient = &recipient as &(dyn Recipient + Send);
        let _ = buf.renc(boxed_key.as_ref(), iter::once(recipient)).unwrap();
    }

    #[test]
    fn decrypt_rejects_truncated_payload() {
        #[expect(deprecated)]
        let key = age::x25519::Identity::generate();
        let recipient = key.to_public();
        let mut encrypted = SecBuf::<Plain>::new(b"test secret".to_vec())
            .encrypt(iter::once(&recipient as &(dyn Recipient + Send)))
            .unwrap()
            .ciphertext
            .into_ciphertext();
        encrypted.pop();

        let decryptor = age::Decryptor::new(encrypted.as_slice()).unwrap();
        let mut reader = decryptor
            .decrypt(iter::once(&key as &dyn Identity))
            .unwrap();
        let mut plaintext = Vec::new();
        assert!(reader.read_to_end(&mut plaintext).is_err());

        assert!(
            SecBuf::<AgeEnc>::new(encrypted.clone())
                .decrypt(&key)
                .is_err()
        );
        assert!(SecBuf::<HostEnc>::new(encrypted).decrypt(&key).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn encrypt_reports_post_quantum_recipients() {
        let encrypt = |recipient: &(dyn Recipient + Send)| {
            SecBuf::<Plain>::new(b"test secret".to_vec())
                .encrypt(iter::once(recipient))
                .unwrap()
                .post_quantum
        };
        #[expect(deprecated)]
        let classic = age::x25519::Identity::generate().to_public();
        assert!(!encrypt(&classic));
        assert!(encrypt(&age::pq::Identity::generate().to_public()));
    }

    #[test]
    fn b3_hex_decode() {
        let _ = blake3::Hash::from_hex(
            hex::decode("21634884238b81de20c58fab119c9e52922c57256234b3658db81c7b9e1f71d5")
                .unwrap()
                .as_bytes(),
        );
    }
}
