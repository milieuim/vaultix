use age::secrecy::ExposeSecret;
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const HOST: &str = "migration-host";
const INSERT_KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        loop {
            let path = std::env::temp_dir().join(format!(
                "vaultix-renc-cli-{}-{timestamp}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temporary directory {}: {error}", path.display()),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    temp: TempDir,
    profile: PathBuf,
    admin_identity: PathBuf,
    host_identity: age::x25519::Identity,
    cache: PathBuf,
    host_cache: PathBuf,
    artifact: PathBuf,
    plaintext: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let temp = TempDir::new();
        fs::write(temp.0.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();

        #[expect(deprecated)]
        let admin = age::x25519::Identity::generate();
        let admin_identity = temp.0.join("admin.agekey");
        write_identity(&admin_identity, &admin);
        #[expect(deprecated)]
        let host_identity = age::x25519::Identity::generate();
        let host_recipient = host_identity.to_public().to_string();
        let plaintext = format!("credential={{{{ {INSERT_KEY} }}}}\n").into_bytes();
        let ciphertext = encrypt(&plaintext, &admin.to_public());
        let source = temp.0.join("source.age");
        fs::write(&source, &ciphertext).unwrap();

        let cache = temp.0.join("cache");
        let host_cache = cache.join(HOST);
        // The legacy cache name is BLAKE3(ciphertext || raw recipient text),
        // without a separator or any deployment metadata.
        let mut hash_input = ciphertext;
        hash_input.extend_from_slice(host_recipient.as_bytes());
        let artifact = host_cache.join(blake3::hash(&hash_input).to_hex().to_string());

        let mut secrets = serde_json::Map::new();
        for (name, id, owner, group, mode, inserted) in [
            (
                "first-binding",
                "11".repeat(32),
                "migration-owner-a",
                "migration-group-a",
                "0400",
                "first deployment value",
            ),
            (
                "second-binding",
                "22".repeat(32),
                "migration-owner-b",
                "migration-group-b",
                "0640",
                "second deployment value",
            ),
        ] {
            let mut insert = serde_json::Map::new();
            insert.insert(
                INSERT_KEY.to_owned(),
                json!({ "order": 0, "content": inserted }),
            );
            secrets.insert(
                name.to_owned(),
                json!({
                    "id": id,
                    "name": name,
                    "file": source,
                    "owner": owner,
                    "group": group,
                    "mode": mode,
                    "path": temp.0.join("deployed").join(name),
                    "insert": insert,
                    "cleanPlaceholder": true
                }),
            );
        }

        // Serialize the pre-migration JSON contract directly so this fixture
        // cannot silently acquire fields or defaults from production structs.
        let profile = temp.0.join("legacy-profile.json");
        let legacy_profile = json!({
            "settings": {
                "decryptedDir": temp.0.join("decrypted"),
                "decryptedDirForUser": temp.0.join("decrypted-for-user"),
                "decryptedMountPoint": temp.0.join("mount"),
                "hostIdentifier": HOST,
                "hostPubkey": host_recipient,
                "hostKeys": [],
                "cacheInStore": host_cache
            },
            "secrets": secrets,
            "templates": {},
            "beforeUserborn": [],
            "placeholder": {}
        });
        fs::write(
            &profile,
            serde_json::to_vec_pretty(&legacy_profile).unwrap(),
        )
        .unwrap();

        Self {
            temp,
            profile,
            admin_identity,
            host_identity,
            cache,
            host_cache,
            artifact,
            plaintext,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vaultix"));
        command
            .current_dir(&self.temp.0)
            .arg("--flake-root")
            .arg(&self.temp.0)
            .arg("--profile")
            .arg(&self.profile)
            .stdin(Stdio::null());
        command
    }

    fn renc(&self, identity: &Path) -> Output {
        self.command()
            .arg("renc")
            .arg("--identity")
            .arg(identity)
            .arg("--cache")
            .arg(&self.cache)
            .output()
            .expect("run vaultix renc")
    }

    fn assert_cache_decrypts(&self) {
        let ciphertext = fs::read(&self.artifact).unwrap();
        assert_eq!(decrypt(&ciphertext, &self.host_identity), self.plaintext);
    }

    fn check(&self) -> Output {
        self.command()
            .arg("check")
            .output()
            .expect("run vaultix check")
    }
}

fn write_identity(path: &Path, identity: &age::x25519::Identity) {
    fs::write(path, format!("{}\n", identity.to_string().expose_secret())).unwrap();
}

#[expect(deprecated)]
fn encrypt(plaintext: &[u8], recipient: &age::x25519::Recipient) -> Vec<u8> {
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient)).unwrap();
    let mut ciphertext = Vec::new();
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(plaintext).unwrap();
    writer.finish().unwrap();
    ciphertext
}

fn decrypt(ciphertext: &[u8], identity: &age::x25519::Identity) -> Vec<u8> {
    let decryptor = age::Decryptor::new(ciphertext).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .unwrap();
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext).unwrap();
    plaintext
}

fn entries(path: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<_> = match fs::read_dir(path) {
        Ok(entries) => entries.map(|entry| entry.unwrap().path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read directory {}: {error}", path.display()),
    };
    entries.sort();
    entries
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "vaultix exited with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_shares_legacy_artifact_across_bindings_and_preserves_it_on_rerun() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.host_cache).unwrap();
    let stale = fixture.host_cache.join("00".repeat(32));
    fs::write(&stale, b"outdated cache artifact").unwrap();
    let other_host = fixture.cache.join("unrelated-host");
    fs::create_dir_all(&other_host).unwrap();
    let other_artifact = other_host.join("33".repeat(32));
    let other_bytes = b"another host's artifact must survive";
    fs::write(&other_artifact, other_bytes).unwrap();

    assert_success(&fixture.renc(&fixture.admin_identity));
    assert_eq!(entries(&fixture.host_cache), vec![fixture.artifact.clone()]);
    assert!(
        !stale.exists(),
        "renc must remove the selected host's stale cache"
    );
    let first_ciphertext = fs::read(&fixture.artifact).unwrap();
    assert_eq!(
        decrypt(&first_ciphertext, &fixture.host_identity),
        fixture.plaintext,
        "renc must preserve the source plaintext, including insert placeholders"
    );
    assert_eq!(entries(&other_host), vec![other_artifact.clone()]);
    assert_eq!(fs::read(&other_artifact).unwrap(), other_bytes);

    // Age encryption is randomized, so byte equality detects re-encryption.
    assert_success(&fixture.renc(&fixture.admin_identity));
    assert_eq!(entries(&fixture.host_cache), vec![fixture.artifact.clone()]);
    assert_eq!(fs::read(&fixture.artifact).unwrap(), first_ciphertext);
    assert_eq!(entries(&other_host), vec![other_artifact.clone()]);
    assert_eq!(fs::read(&other_artifact).unwrap(), other_bytes);
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_with_incorrect_admin_identity_fails_without_creating_an_artifact() {
    let fixture = Fixture::new();
    let wrong_identity = fixture.temp.0.join("wrong-admin.agekey");
    #[expect(deprecated)]
    let wrong = age::x25519::Identity::generate();
    write_identity(&wrong_identity, &wrong);

    let output = fixture.renc(&wrong_identity);
    assert!(
        !output.status.success(),
        "renc unexpectedly accepted an unrelated administrator identity\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !fixture.artifact.exists(),
        "failed decryption must not leave even an empty cache artifact"
    );
    assert!(
        entries(&fixture.host_cache).is_empty(),
        "failed decryption must not publish artifacts under other names"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_warns_once_per_host_for_classic_recipient_and_not_for_pq() {
    let fixture = Fixture::new();
    let second_source = fixture.temp.0.join("source-two.age");
    let admin_bytes = fs::read_to_string(&fixture.admin_identity).unwrap();
    let admin_id: age::x25519::Identity = admin_bytes.trim().parse().unwrap();
    let second_ciphertext = encrypt(b"second secret\n", &admin_id.to_public());
    fs::write(&second_source, &second_ciphertext).unwrap();

    let mut profile: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.profile).unwrap()).unwrap();
    profile["secrets"]["third-binding"] = json!({
        "id": "33".repeat(32),
        "name": "third-binding",
        "file": second_source,
        "owner": "migration-owner-c",
        "group": "migration-group-c",
        "mode": "0400",
        "path": fixture.temp.0.join("deployed").join("third-binding"),
        "insert": {},
        "cleanPlaceholder": true
    });
    fs::write(
        &fixture.profile,
        serde_json::to_vec_pretty(&profile).unwrap(),
    )
    .unwrap();

    let classic_output = fixture
        .command()
        .env_remove("AGE_PQC_WARNINGS")
        .arg("renc")
        .arg("--identity")
        .arg(&fixture.admin_identity)
        .arg("--cache")
        .arg(&fixture.cache)
        .output()
        .expect("run vaultix renc with classic host key");
    assert_success(&classic_output);
    let classic_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&classic_output.stdout),
        String::from_utf8_lossy(&classic_output.stderr)
    );
    let warning =
        format!("The cache of host `{HOST}` is encrypted to a key that is not post-quantum.");
    assert_eq!(
        classic_logs.matches(&warning).count(),
        1,
        "expected exactly one PQC warning for two secrets of one host:\n{classic_logs}"
    );

    let pq_host = age::pq::Identity::generate();
    profile["settings"]["hostPubkey"] = json!(pq_host.to_public().to_string());
    let pq_profile = fixture.temp.0.join("pq-profile.json");
    fs::write(&pq_profile, serde_json::to_vec_pretty(&profile).unwrap()).unwrap();
    let pq_cache = fixture.temp.0.join("pq-cache");
    let pq_output = Command::new(env!("CARGO_BIN_EXE_vaultix"))
        .current_dir(&fixture.temp.0)
        .env_remove("AGE_PQC_WARNINGS")
        .arg("--flake-root")
        .arg(&fixture.temp.0)
        .arg("--profile")
        .arg(&pq_profile)
        .arg("renc")
        .arg("--identity")
        .arg(&fixture.admin_identity)
        .arg("--cache")
        .arg(&pq_cache)
        .stdin(Stdio::null())
        .output()
        .expect("run vaultix renc with PQ host key");
    assert_success(&pq_output);
    let pq_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&pq_output.stdout),
        String::from_utf8_lossy(&pq_output.stderr)
    );
    assert!(
        !pq_logs.contains("not post-quantum"),
        "unexpected PQC warning for PQ host key:\n{pq_logs}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_repairs_empty_cache_and_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    assert_success(&fixture.renc(&fixture.admin_identity));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    // New files should follow the same umask as an ordinary file in this directory.
    let reference = fixture.host_cache.join("reference");
    fs::File::create(&reference).unwrap();
    assert_eq!(mode(&fixture.artifact), mode(&reference));
    fs::remove_file(reference).unwrap();
    let manifest = fixture.command().arg("plan").output().unwrap();
    assert_success(&manifest);
    let plan = fixture.temp.0.join("plan.json");
    fs::write(&plan, manifest.stdout).unwrap();
    fs::write(&fixture.artifact, b"").unwrap();
    fs::set_permissions(&fixture.artifact, fs::Permissions::from_mode(0o640)).unwrap();
    for profile in [&fixture.profile, &plan] {
        for operation in ["check", "plan"] {
            let output = Command::new(env!("CARGO_BIN_EXE_vaultix"))
                .arg("-p")
                .arg(profile)
                .arg(operation)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("invalid"));
        }
    }
    assert_success(&fixture.renc(&fixture.admin_identity));
    assert_success(&fixture.check());
    assert_eq!(mode(&fixture.artifact), 0o640);
    fixture.assert_cache_decrypts();
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_replaces_symlinks_without_writing_through_them() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.host_cache).unwrap();
    let target = fixture.temp.0.join("target");
    fs::write(&target, b"unchanged").unwrap();
    std::os::unix::fs::symlink(&target, &fixture.artifact).unwrap();
    assert!(!fixture.check().status.success());
    assert!(
        !fixture
            .command()
            .arg("plan")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_success(&fixture.renc(&fixture.admin_identity));
    assert!(!fixture.artifact.is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"unchanged");
    fixture.assert_cache_decrypts();
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_rejects_a_directory_at_the_cache_path() {
    let fixture = Fixture::new();
    fs::create_dir_all(&fixture.host_cache).unwrap();
    fs::create_dir(&fixture.artifact).unwrap();
    assert!(!fixture.check().status.success());
    let output = fixture.renc(&fixture.admin_identity);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("directory"));
    assert!(fixture.artifact.is_dir());
    assert_eq!(entries(&fixture.host_cache), vec![fixture.artifact]);
}

#[test]
#[cfg_attr(miri, ignore)]
fn check_accepts_legacy_profile_with_host_cache_in_store_after_renc() {
    let fixture = Fixture::new();
    assert!(
        !fixture.check().status.success(),
        "check must reject a profile whose re-encrypted artifact is missing"
    );

    assert_success(&fixture.renc(&fixture.admin_identity));
    assert_eq!(entries(&fixture.host_cache), vec![fixture.artifact.clone()]);
    assert_success(&fixture.check());
}

#[test]
#[cfg_attr(miri, ignore)]
fn deployment_manifest_uses_host_ciphertext_without_original_sources() {
    let fixture = Fixture::new();
    assert!(
        !fixture
            .command()
            .arg("plan")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_success(&fixture.renc(&fixture.admin_identity));
    let output = fixture
        .command()
        .env("RUST_LOG", "trace")
        .arg("plan")
        .output()
        .unwrap();
    assert_success(&output);
    let manifest: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    // Only what activation needs: no cache key inputs, no placeholder table.
    let mut keys = manifest.as_object().unwrap().keys().collect::<Vec<_>>();
    keys.sort();
    assert_eq!(
        keys,
        [
            "decryptedMountPoint",
            "early",
            "hostKeys",
            "hostPubkey",
            "normal",
            "schemaVersion"
        ]
    );
    assert_eq!(manifest["early"], json!(null));
    for binding in ["first-binding", "second-binding"] {
        assert_eq!(
            manifest["normal"]["values"][binding]["ciphertext"],
            json!(fixture.artifact)
        );
    }
    assert_eq!(
        manifest["normal"]["secrets"][1]["install"]["mode"],
        json!(0o640)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("source.age"));
    let path = fixture.temp.0.join("deployment.json");
    fs::write(&path, &output.stdout).unwrap();
    let run = |operation: &str| {
        Command::new(env!("CARGO_BIN_EXE_vaultix"))
            .arg("--profile")
            .arg(&path)
            .arg(operation)
            .output()
            .unwrap()
    };
    fs::remove_file(fixture.temp.0.join("source.age")).unwrap();
    assert_success(&run("check"));
    let repeated = run("plan");
    assert_success(&repeated);
    assert_eq!(repeated.stdout, output.stdout);
    assert!(!fixture.check().status.success());
    // A manifest from an older Vaultix is rejected, even when it is otherwise complete.
    fs::write(&path, r#"{"schemaVersion":1,"profile":{}}"#).unwrap();
    for operation in ["check", "deploy"] {
        let unsupported = run(operation);
        assert!(!unsupported.status.success());
        assert!(
            String::from_utf8_lossy(&unsupported.stderr)
                .contains("unsupported deployment manifest version 1; expected 2")
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn renc_keeps_both_recipient_generations_for_the_same_host() {
    let fixture = Fixture::new();
    #[expect(deprecated)]
    let next_identity = age::x25519::Identity::generate();
    let next_recipient = next_identity.to_public().to_string();
    let mut next: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.profile).unwrap()).unwrap();
    next["settings"]["hostPubkey"] = json!(next_recipient);
    let source = next["secrets"]["first-binding"]["file"].as_str().unwrap();
    let mut key_input = fs::read(source).unwrap();
    key_input.extend_from_slice(next_recipient.as_bytes());
    let next_artifact = fixture
        .host_cache
        .join(blake3::hash(&key_input).to_string());
    let next_profile = fixture.temp.0.join("next-profile.json");
    fs::write(&next_profile, serde_json::to_vec(&next).unwrap()).unwrap();
    let run = || {
        fixture
            .command()
            .arg("--profile")
            .arg(&next_profile)
            .arg("renc")
            .arg("--identity")
            .arg(&fixture.admin_identity)
            .arg("--cache")
            .arg(&fixture.cache)
            .output()
            .unwrap()
    };
    assert_success(&run());
    let first = fs::read(&fixture.artifact).unwrap();
    let second = fs::read(&next_artifact).unwrap();
    assert_eq!(decrypt(&first, &fixture.host_identity), fixture.plaintext);
    assert_eq!(decrypt(&second, &next_identity), fixture.plaintext);
    assert_success(&run());
    assert_eq!(fs::read(&fixture.artifact).unwrap(), first);
    assert_eq!(fs::read(&next_artifact).unwrap(), second);
    assert_eq!(entries(&fixture.host_cache).len(), 2);
}

#[test]
#[cfg_attr(miri, ignore)]
fn plan_rejects_an_invalid_mode_before_activation() {
    let fixture = Fixture::new();
    assert_success(&fixture.renc(&fixture.admin_identity));
    let mut profile: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.profile).unwrap()).unwrap();
    profile["secrets"]["second-binding"]["mode"] = json!("u=r");
    fs::write(&fixture.profile, serde_json::to_vec(&profile).unwrap()).unwrap();

    let output = fixture.command().arg("plan").output().unwrap();
    assert!(!output.status.success(), "plan accepted an invalid mode");
    assert!(output.stdout.is_empty(), "plan wrote a partial manifest");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot install secret `second-binding`"),
        "{stderr}"
    );
    assert!(stderr.contains("invalid mode `u=r`"), "{stderr}");
}
