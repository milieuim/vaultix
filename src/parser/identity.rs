use age::{
    Identity, IdentityFile, NoCallbacks, Recipient,
    secrecy::{ExposeSecret, SecretSlice},
};
use age_core::format::{FileKey, Stanza};
use eyre::{Context, eyre};
use log::{debug, warn};
use serde::Deserialize;
use std::{cell::Cell, rc::Rc};

use super::super::util::callback::{UiCallbacks, read_secret};

#[derive(Debug, Deserialize, Clone)]
pub struct RawIdentity(String);

pub struct ParsedIdentity {
    pub identity: Box<dyn Identity>,
    pub recipient: Box<dyn Recipient + Send>,
    /// Set when `identity` decrypted a file with a key other than the key of `recipient`.
    pub decrypted_with_other_key: Rc<Cell<bool>>,
}

impl From<String> for RawIdentity {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl ParsedIdentity {
    pub fn from_exist(identity: Box<dyn Identity>, recipient: Box<dyn Recipient + Send>) -> Self {
        Self {
            identity,
            recipient,
            decrypted_with_other_key: Rc::default(),
        }
    }
    pub fn _get_identity(&self) -> &dyn Identity {
        self.identity.as_ref()
    }
    pub fn _get_recipient(&self) -> &dyn Recipient {
        self.recipient.as_ref()
    }
}

/// Every key of one identity file, tried in file order like `age --decrypt -i FILE`.
struct IdentityList {
    identities: Vec<Box<dyn Identity + Send + Sync>>,
    /// The index of the key that `edit` encrypts to, if Vaultix can tell.
    encryption_key: Option<usize>,
    decrypted_with_other_key: Rc<Cell<bool>>,
}

impl IdentityList {
    fn unwrap_with(
        &self,
        unwrap: impl Fn(&dyn Identity) -> Option<Result<FileKey, age::DecryptError>>,
    ) -> Option<Result<FileKey, age::DecryptError>> {
        let (index, result) =
            self.identities
                .iter()
                .enumerate()
                .find_map(|(index, identity)| {
                    unwrap(identity.as_ref()).map(|result| (index, result))
                })?;
        if result.is_ok() && self.encryption_key.is_some_and(|key| key != index) {
            self.decrypted_with_other_key.set(true);
        }
        Some(result)
    }
}

impl Identity for IdentityList {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.unwrap_with(|identity| identity.unwrap_stanza(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        self.unwrap_with(|identity| identity.unwrap_stanzas(stanzas))
    }
}

/// The kind of a key line in an identity file, judged only by its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyLine {
    Classic,
    PostQuantum,
    LowerCaseNative,
    Other,
}

fn classify_key_lines(contents: &[u8]) -> Vec<KeyLine> {
    contents
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"#"))
        .map(|line| {
            if line.starts_with(b"AGE-SECRET-KEY-PQ-1") {
                KeyLine::PostQuantum
            } else if line.starts_with(b"AGE-SECRET-KEY-1") {
                KeyLine::Classic
            } else if line.starts_with(b"age-secret-key-") {
                KeyLine::LowerCaseNative
            } else {
                KeyLine::Other
            }
        })
        .collect()
}

/// age derives recipients for native keys first, in file order, so `edit` encrypts to the
/// first native key. Returns true when that key is not post-quantum but a later key is.
fn post_quantum_key_is_not_first(key_lines: &[KeyLine]) -> bool {
    let first_native = key_lines
        .iter()
        .find(|line| matches!(line, KeyLine::Classic | KeyLine::PostQuantum));
    first_native == Some(&KeyLine::Classic) && key_lines.contains(&KeyLine::PostQuantum)
}

/// Decrypts with every key in the identity file and encrypts to the first recipient.
fn from_identity_file(
    identity_file: IdentityFile<NoCallbacks>,
    key_lines: &[KeyLine],
    filename: &str,
) -> Result<ParsedIdentity> {
    #[cfg(feature = "plugin")]
    let identity_file = identity_file.with_callbacks(UiCallbacks::new());

    if post_quantum_key_is_not_first(key_lines) {
        warn!(
            "Identity file {filename} has an AGE-SECRET-KEY-1 key before an AGE-SECRET-KEY-PQ-1 key. \
             `edit` encrypts only to the first of these keys, so edited secrets are not \
             post-quantum. Move the AGE-SECRET-KEY-PQ-1 line above the AGE-SECRET-KEY-1 line."
        );
    }

    let recipient = identity_file
        .to_recipients()
        .wrap_err_with(|| format!("derive a recipient from identity file {filename} failed"))?
        .into_iter()
        .next()
        .ok_or_else(|| eyre!("identity file {filename} contains no identity"))?;
    let identities = identity_file
        .into_identities()
        .wrap_err_with(|| format!("load the keys of identity file {filename} failed"))?;
    // Each key line is one entry of the identity file, so the first native line is the
    // key of `recipient`. Without a native key, Vaultix cannot tell which key it is.
    let encryption_key = key_lines
        .iter()
        .position(|line| matches!(line, KeyLine::Classic | KeyLine::PostQuantum))
        .filter(|_| key_lines.len() == identities.len());
    let decrypted_with_other_key = Rc::new(Cell::new(false));
    Ok(ParsedIdentity {
        identity: Box::new(IdentityList {
            identities,
            encryption_key,
            decrypted_with_other_key: Rc::clone(&decrypted_with_other_key),
        }),
        recipient,
        decrypted_with_other_key,
    })
}

fn unusable_identity_error(
    filename: &str,
    key_lines: &[KeyLine],
    identity_file_error: io::Error,
    ssh_error: io::Error,
) -> eyre::Report {
    let mut message = format!(
        "Cannot use {filename} as an identity. Vaultix accepts an age identity file, a \
         passphrase-encrypted age identity file, or an Ed25519 or RSA SSH private key.\n\
         As an age identity file: {identity_file_error}\n\
         As an SSH private key: {ssh_error}"
    );
    if key_lines.contains(&KeyLine::LowerCaseNative) {
        message.push_str(
            "\nHint: age 0.13 accepts native identities only in upper case. Write the key \
             line in upper case, starting with `AGE-SECRET-KEY-`.",
        );
    }
    eyre!(message)
}

use std::io::{self, BufReader, Read};
enum PeekState {
    Peeking { consumed: usize },
    Reading,
}

struct PeekableReader<R: Read> {
    inner: BufReader<R>,
    state: PeekState,
}

/// See <https://github.com/str4d/rage/blob/d7c727aef96cc007e142f5b21c0d19210154b3c7/age/src/cli_common.rs>
/// Same as default buffer size for `BufReader`, but hard-coded so we know exactly what
/// the buffer size is, and therefore can detect if the entire file fits into a single
/// buffer.
///
/// This must be at least 71 bytes to ensure the correct behaviour of
/// `PeekableReader::fill_buf`. See the comments in that method.
const PEEKABLE_SIZE: usize = 8 * 1024;

impl<R: io::Read> PeekableReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: BufReader::with_capacity(PEEKABLE_SIZE, inner),
            state: PeekState::Peeking { consumed: 0 },
        }
    }
}

impl<R: io::Read> io::Read for PeekableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.state {
            PeekState::Peeking { .. } => {
                // Perform a read that will never exceed the size of the inner buffer.
                use std::io::BufRead;
                let nread = {
                    let mut rem = self.fill_buf()?;
                    rem.read(buf)?
                };
                self.consume(nread);
                Ok(nread)
            }
            PeekState::Reading => self.inner.read(buf),
        }
    }
}

impl<R: io::Read> io::BufRead for PeekableReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self.state {
            PeekState::Peeking { consumed } => {
                let inner_len = self.inner.fill_buf()?.len();
                if inner_len == 0 {
                    // This state only occurs when the underlying data source is empty.
                    // Don't fall through to change the state to `Reading`, because we can
                    // always reset an empty stream.
                    assert_eq!(consumed, 0);
                    Ok(&[])
                } else if consumed < inner_len {
                    // Re-call so we aren't extending the lifetime of the mutable borrow
                    // on `self.inner` to outside the conditional, which would prevent us
                    // from performing other mutable operations on the other side.
                    Ok(&self.inner.fill_buf()?[consumed..])
                } else if inner_len < PEEKABLE_SIZE {
                    // We have read the entire file into a single buffer and consumed all
                    // of it. Don't fall through to change the state to `Reading`, because
                    // we can always reset a single-buffer stream.
                    //
                    // Note that we cannot distinguish between the file being the exact
                    // same size as our buffer, and the file being larger than it. But
                    // this only becomes relevant if we cannot distinguish between the
                    // kinds of identity files we support parsing, within a single buffer.
                    // We should always be able to distinguish before then, because we
                    // parse in the following order:
                    //
                    // - Encrypted identities, which are parsed incrementally as age
                    //   ciphertexts with optional armor, and can be detected in at most
                    //   70 bytes.
                    // - SSH identities, which are parsed as a PEM encoding and can be
                    //   detected in at most 36 bytes.
                    // - Identity files, which have one identity per line and therefore
                    //   can have arbitrarily long lines. We intentionally try this format
                    //   last.
                    assert_eq!(consumed, inner_len);
                    Ok(&[])
                } else {
                    // We're done peeking.
                    self.inner.consume(consumed);
                    self.state = PeekState::Reading;
                    self.inner.fill_buf()
                }
            }
            PeekState::Reading => self.inner.fill_buf(),
        }
    }

    fn consume(&mut self, amt: usize) {
        match &mut self.state {
            PeekState::Peeking { consumed, .. } => *consumed += amt,
            PeekState::Reading => self.inner.consume(amt),
        }
    }
}

/// A guard that helps to ensure that standard input is only used once.
pub struct StdinGuard {
    stdin_used: bool,
}

/// Wrapper around a [`File`].
pub struct FileReader {
    inner: std::fs::File,
    #[allow(dead_code)]
    filename: String,
}

/// Wrapper around either a file or standard input.
pub enum InputReader {
    /// Wrapper around a file.
    File(FileReader),

    /// Wrapper around standard input.
    Stdin(io::Stdin),
}

impl Read for InputReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            InputReader::File(f) => f.inner.read(buf),
            InputReader::Stdin(handle) => handle.read(buf),
        }
    }
}

impl InputReader {
    /// Reads input from the given filename, or standard input if `None` or `Some("-")`.
    pub fn new(input: Option<String>) -> io::Result<Self> {
        if let Some(filename) = input {
            // Respect the Unix convention that "-" as an input filename
            // parameter is an explicit request to use standard input.
            return Ok(InputReader::File(FileReader {
                inner: std::fs::File::open(&filename)?,
                filename,
            }));
        }

        Ok(InputReader::Stdin(io::stdin()))
    }
}

use eyre::Result;
impl StdinGuard {
    /// Constructs a new `StdinGuard`.
    ///
    /// `input_is_stdin` should be set to `true` if standard input is being used for
    /// plaintext input during encryption, or ciphertext input during decryption.
    pub fn new(input_is_stdin: bool) -> Self {
        Self {
            stdin_used: input_is_stdin,
        }
    }

    fn open(&mut self, filename: String) -> Result<InputReader> {
        let input = InputReader::new(Some(filename))?;
        if matches!(input, InputReader::Stdin(_)) {
            if self.stdin_used {
                // TODO: refine error type
                return Err(eyre!("multiple stdin"));
            }
            self.stdin_used = true;
        }
        Ok(input)
    }
}

impl TryInto<ParsedIdentity> for RawIdentity {
    type Error = eyre::ErrReport;
    fn try_into(self) -> std::result::Result<ParsedIdentity, Self::Error> {
        let Self(identity_filename) = self;
        if identity_filename.is_empty() {
            Err(eyre!(
                "No identity found, require `vaultix.settings.identity`."
            ))
        } else {
            let contents = std::fs::read(&identity_filename)
                .map(SecretSlice::from)
                .wrap_err_with(|| format!("read identity file {identity_filename} failed"))?;
            let key_lines = classify_key_lines(contents.expose_secret());
            let identity_file_error = match IdentityFile::from_buffer(contents.expose_secret()) {
                Ok(identity_file) => {
                    return from_identity_file(identity_file, &key_lines, &identity_filename);
                }
                Err(error) => error,
            };

            // check for encrypted identity file (age -p)
            let decryptor = std::fs::File::open(&identity_filename)
                .ok()
                .and_then(|file| age::Decryptor::new_buffered(BufReader::new(file)).ok());
            if let Some(decryptor) = decryptor.filter(|d| d.is_scrypt()) {
                debug!("Detected encrypted identity file, prompting for passphrase");

                let passphrase = read_secret(
                    &format!("Enter passphrase for identity file {}", identity_filename),
                    "Passphrase",
                    None,
                )
                .map_err(|e| eyre!("Failed to read passphrase: {e}"))?;

                let scrypt_identity = age::scrypt::Identity::new(passphrase);
                let mut reader = decryptor
                    .decrypt(std::iter::once(&scrypt_identity as &dyn age::Identity))
                    .wrap_err_with(|| {
                        format!("decrypt identity file {identity_filename} failed")
                    })?;
                // Reserve space up front, so that growing the buffer does not leave copies of
                // the identity in freed memory.
                let mut decrypted = Vec::with_capacity(8 * 1024);
                reader.read_to_end(&mut decrypted).wrap_err_with(|| {
                    format!("decrypt identity file {identity_filename} failed")
                })?;
                let decrypted = SecretSlice::from(decrypted);
                let identity_file = IdentityFile::from_buffer(decrypted.expose_secret())
                    .wrap_err_with(|| {
                        format!("parse decrypted identity file {identity_filename} failed")
                    })?;
                return from_identity_file(
                    identity_file,
                    &classify_key_lines(decrypted.expose_secret()),
                    &identity_filename,
                );
            }

            // single multi-line ssh key handle
            debug!("searching ssh key as identity");
            let mut stdin_guard = StdinGuard::new(false); // no stdin, only from file

            let mut reader = PeekableReader::new(stdin_guard.open(identity_filename.clone())?);

            match age::ssh::Identity::from_buffer(&mut reader, Some(identity_filename.clone())) {
                Ok(age::ssh::Identity::Unsupported(k)) => {
                    Err(eyre!("unsupported key: {identity_filename}, {k:#?}"))
                }
                Ok(identity) => {
                    let ident = Box::new(identity.clone().with_callbacks(UiCallbacks::new()));
                    #[expect(deprecated)]
                    match age::ssh::Recipient::try_from(identity).map(Box::new) {
                        Ok(recip) => Ok(ParsedIdentity::from_exist(ident, recip)),
                        Err(e) => Err(eyre!("failed converting ssh key to recipient: {e:#?}")),
                    }
                }
                Err(ssh_error) => Err(unusable_identity_error(
                    &identity_filename,
                    &key_lines,
                    identity_file_error,
                    ssh_error,
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::{ExposeSecret, SecretString};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_encrypted_identity_parsing() {
        // Decrypt with every identity and encrypt to the first one.
        #[expect(deprecated)]
        let id = age::x25519::Identity::generate();
        let binding = id.to_string();
        let id_str = binding.expose_secret();
        #[expect(deprecated)]
        let second_id = age::x25519::Identity::generate();
        let second_binding = second_id.to_string();
        let second_id_str = second_binding.expose_secret();

        // Encrypt with passphrase "testpass"
        let passphrase = SecretString::from("testpass".to_string());
        let encryptor = age::Encryptor::with_user_passphrase(passphrase);

        let mut encrypted_data = vec![];
        let mut writer = encryptor.wrap_output(&mut encrypted_data).unwrap();
        writer
            .write_all(format!("{id_str}\n{second_id_str}\n").as_bytes())
            .unwrap();
        writer.finish().unwrap();

        // Write to temp file
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("vaultix_test_{}", epoch));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let id_path = temp_dir.join("id.age");
        std::fs::write(&id_path, encrypted_data).unwrap();

        // Create mock pinentry
        let pinentry_path = temp_dir.join("pinentry-mock");
        {
            let mut f = File::create(&pinentry_path).unwrap();
            f.write_all(
                b"#!/bin/sh
echo \"OK\"
while read line; do
    if echo \"$line\" | grep -q \"GETPIN\"; then
        echo \"D testpass\"
        echo \"OK\"
        exit 0
    fi
    echo \"OK\"
done
",
            )
            .unwrap();
        }

        let mut perms = std::fs::metadata(&pinentry_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&pinentry_path, perms).unwrap();

        let previous_pinentry = std::env::var_os("PINENTRY_PROGRAM");
        unsafe {
            std::env::set_var("PINENTRY_PROGRAM", &pinentry_path);
        }

        let raw = RawIdentity(id_path.to_string_lossy().to_string());
        let parsed: Result<ParsedIdentity, _> = raw.try_into();

        let parsed = parsed.unwrap();
        let encrypt = |recipient: &dyn age::Recipient| {
            let mut ciphertext = Vec::new();
            let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
            let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
            writer.write_all(b"test secret").unwrap();
            writer.finish().unwrap();
            ciphertext
        };
        let decrypt = |ciphertext: Vec<u8>, identity: &dyn age::Identity| {
            let decryptor = age::Decryptor::new(ciphertext.as_slice()).unwrap();
            let mut reader = decryptor.decrypt(std::iter::once(identity)).unwrap();
            let mut plaintext = Vec::new();
            reader.read_to_end(&mut plaintext).unwrap();
            assert_eq!(plaintext.as_slice(), b"test secret");
        };

        decrypt(encrypt(&id.to_public()), parsed.identity.as_ref());
        decrypt(encrypt(&second_id.to_public()), parsed.identity.as_ref());
        decrypt(encrypt(parsed.recipient.as_ref()), &id);

        let pinentry = std::fs::read_to_string(&pinentry_path).unwrap();
        std::fs::write(
            &pinentry_path,
            pinentry.replace("D testpass", "D wrongpass"),
        )
        .unwrap();
        let wrong_passphrase: Result<ParsedIdentity, _> =
            RawIdentity(id_path.to_string_lossy().to_string()).try_into();
        unsafe {
            if let Some(previous) = previous_pinentry {
                std::env::set_var("PINENTRY_PROGRAM", previous);
            } else {
                std::env::remove_var("PINENTRY_PROGRAM");
            }
        }
        assert!(
            wrong_passphrase
                .err()
                .unwrap()
                .to_string()
                .contains("decrypt identity file")
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    fn write_identity_file(name: &str, contents: &str) -> std::path::PathBuf {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("vaultix_identity_{name}_{epoch}"));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let path = temp_dir.join("identity.txt");
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn encrypt_to(recipient: &dyn age::Recipient) -> Vec<u8> {
        let mut ciphertext = Vec::new();
        let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(b"test secret").unwrap();
        writer.finish().unwrap();
        ciphertext
    }

    fn assert_decrypts(ciphertext: Vec<u8>, identity: &dyn age::Identity) {
        let decryptor = age::Decryptor::new(ciphertext.as_slice()).unwrap();
        let mut reader = decryptor.decrypt(std::iter::once(identity)).unwrap();
        let mut plaintext = Vec::new();
        reader.read_to_end(&mut plaintext).unwrap();
        assert_eq!(plaintext.as_slice(), b"test secret");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn decrypts_with_every_key_and_encrypts_to_first_native_key() {
        #[expect(deprecated)]
        let classic = age::x25519::Identity::generate();
        let pq = age::pq::Identity::generate();
        let path = write_identity_file(
            "pq_first",
            &format!(
                "# new key first\n{}\n\n{}\n",
                pq.to_string().expose_secret(),
                classic.to_string().expose_secret()
            ),
        );

        let parsed: Result<ParsedIdentity, _> =
            RawIdentity(path.to_string_lossy().to_string()).try_into();
        let parsed = parsed.expect("parse an identity file with two keys");
        assert_decrypts(encrypt_to(&pq.to_public()), parsed.identity.as_ref());
        assert!(!parsed.decrypted_with_other_key.get());
        assert_decrypts(encrypt_to(&classic.to_public()), parsed.identity.as_ref());
        assert!(parsed.decrypted_with_other_key.get());
        assert_decrypts(encrypt_to(parsed.recipient.as_ref()), &pq);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn detects_post_quantum_key_after_classic_key() {
        use KeyLine::*;
        let lines = |contents: &str| classify_key_lines(contents.as_bytes());
        assert_eq!(
            lines("# comment\nAGE-SECRET-KEY-1A\r\n\nAGE-SECRET-KEY-PQ-1B\nAGE-PLUGIN-X-1C\n"),
            [Classic, PostQuantum, Other]
        );
        assert!(post_quantum_key_is_not_first(&[Classic, PostQuantum]));
        assert!(post_quantum_key_is_not_first(&[
            Other,
            Classic,
            PostQuantum
        ]));
        assert!(!post_quantum_key_is_not_first(&[PostQuantum, Classic]));
        assert!(!post_quantum_key_is_not_first(&[
            Other,
            PostQuantum,
            Classic
        ]));
        assert!(!post_quantum_key_is_not_first(&[Classic, Other]));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn explains_lower_case_identity_without_leaking_it() {
        #[expect(deprecated)]
        let classic = age::x25519::Identity::generate();
        let lower_case = classic.to_string().expose_secret().to_lowercase();
        let path = write_identity_file("lower_case", &format!("{lower_case}\n"));

        let result: Result<ParsedIdentity, _> =
            RawIdentity(path.to_string_lossy().to_string()).try_into();
        let error = format!("{:?}", result.err().unwrap());
        assert!(error.contains("non-identity data on line 1"), "{error}");
        assert!(error.contains("upper case"), "{error}");
        assert!(
            !error.contains(&lower_case[15..]),
            "the error leaks the key"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
