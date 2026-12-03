# Migrate to Post-Quantum Keys

Vaultix supports post-quantum (PQ) age keys. A PQ key combines ML-KEM-768 with X25519. Classic keys are X25519 age keys (`age1...`, `AGE-SECRET-KEY-1...`) and SSH keys (`ssh-ed25519`, `ssh-rsa`). They use elliptic curve cryptography or RSA, which a future quantum computer could break. Future improvements to attack algorithms could also make this possible sooner. An attacker who records your ciphertexts today could decrypt them later.

In October 2026, NIST set a schedule for these algorithms. NIST will deprecate RSA and elliptic curve cryptography after 2030 and disallow them under its standards after 2035 ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)). For more information about age keys, see the [age post-quantum warning](https://age-encryption.org/pq-warning).

Vaultix uses keys in two places. You can migrate them separately:

| Keys | Options | They protect |
|---|---|---|
| Administrator and backup keys | [identity](./flake-module.md#identity) and [extraRecipients](./flake-module.md#extrarecipients) in `flake.vaultix` | The source `.age` files in your repository |
| Host keys | [hostPubkey](./option-settings.md#hostpubkey) and [hostKeys](./option-settings.md#hostkeys) in `vaultix.settings` | The host caches that [renc](./nix-apps.md#renc) writes |

Migrate the hosts one at a time, before or after the administrator key. Change the administrator key and the backup keys together, because age cannot encrypt one file to PQ keys and classic keys at the same time.

> [!WARNING]
> Migration protects only the ciphertexts that Vaultix writes from now on. The old ciphertexts stay in your Git history and in every copy of your repository. If someone could have recorded them, for example because the repository is public, also change the secret values themselves.

## Before you start

+ Update Vaultix to a version that supports PQ keys.
+ Get a key generator that supports PQ keys: age 1.3 or later, or rage 0.13 or later. The commands below use age from nixpkgs. Run them in `nix shell nixpkgs#age`.
+ Make a backup copy of your identity file.

## Migrate a host

Do these steps for each host.

1. On the host, generate a PQ key in a directory that persists across reboots, and print its public key:

   ```bash
   sudo install -d -m 700 /var/lib/vaultix
   sudo nix shell nixpkgs#age -c age-keygen -pq -o /var/lib/vaultix/host.key
   sudo nix shell nixpkgs#age -c age-keygen -y /var/lib/vaultix/host.key
   ```

   `age-keygen` makes the key file readable only by root. Keep the private key on the host, and do not add it to your repository.

2. In the configuration of the host, set the public key and the path of the private key:

   ```nix
   vaultix.settings = {
     hostPubkey = "age1pq1...";
     hostKeys = [ "/var/lib/vaultix/host.key" ];
   };
   ```

   This `hostKeys` value replaces the default SSH host keys. The SSH server continues to use its own keys.

3. Re-encrypt the secrets for the host, add the cache to Git, and deploy the configuration:

   ```bash
   nix run .#vaultix.app.x86_64-linux.renc
   git add ./secrets/cache
   ```

The private key must be on the host before the new configuration activates. If it is not, activation fails with ``No usable `age` host private key``.

## Migrate the administrator and backup keys

1. Generate a PQ administrator key, and put it **above** the old key in your identity file. Vaultix decrypts with every key in the file, and [edit](./nix-apps.md#edit) encrypts to the first `AGE-SECRET-KEY-` line. Keep the old key in the file until step 5.

   In the commands below, replace `identity.txt` or `identity.age` with the file that `vaultix.identity` points to. The commands run in a subshell, so that `umask 077` makes the new file readable only by you without changing your shell.

   For an identity file without a passphrase:

   ```bash
   (
     umask 077
     { age-keygen -pq; cat identity.txt; } > identity-new.txt
   )
   mv identity-new.txt identity.txt
   ```

   For a passphrase-protected identity file, the commands keep the plaintext keys in memory. `age -d` asks for the old passphrase, and `age -p` asks for a new one:

   ```bash
   (
     umask 077
     identity=$(age-keygen -pq; age -d identity.age)
     printf '%s\n' "$identity" | age -p -o identity-new.age
   )
   mv identity-new.age identity.age
   ```

   If your identity is a plugin key, such as a YubiKey, check whether the plugin can make PQ keys. Vaultix has not been tested with PQ plugin keys.

2. Replace each key in `extraRecipients` with a PQ public key. Each backup holder runs `age-keygen -pq -o backup.key` and sends you the output of `age-keygen -y backup.key`.

   ```nix
   flake.vaultix.extraRecipients = [ "age1pq1..." ];
   ```

   If any key stays classic, `edit` fails with `Cannot combine post-quantum and non-post-quantum recipients`.

3. Re-encrypt each secret. Open it with `edit` and save it without changes. Because the old key decrypted the file, `edit` writes it again for the new keys. To do this for all files without an editor, use `true` as the editor:

   ```bash
   for file in ./secrets/*.age; do
     VISUAL=true nix run .#vaultix.app.x86_64-linux.edit -- "$file"
   done
   ```

   Change the file pattern if your secrets are in other directories.

4. Make sure that every file uses PQ encryption. This command prints the files that do not:

   ```bash
   for file in ./secrets/*.age; do
     age-inspect "$file" | grep -q 'This file uses post-quantum encryption' || echo "$file"
   done
   ```

5. Remove the old key from your identity file. Anyone who has the old key can read the old ciphertexts in your Git history. Keep it as safe as before, or destroy it.

6. Re-encrypt the host caches, add the changes to Git, and deploy:

   ```bash
   nix run .#vaultix.app.x86_64-linux.renc
   git add ./secrets
   ```

## Warnings

Vaultix logs a warning when `edit` or `renc` encrypts to a key that is not PQ. `renc` warns once for each host. The check uses the `postquantum` label that age sets for each key, so it also works for plugin keys.

Vaultix also logs a warning if a classic `AGE-SECRET-KEY-1` line comes before a PQ line in your identity file, because `edit` then does not use the PQ key.

To hide the warnings about classic keys, set the same environment variable as rage:

```bash
export AGE_PQC_WARNINGS=SILENCE_I_KNOW_ITS_NOT_SAFE
```

## Limitations

+ OpenSSH PQ host keys, such as `ssh-mldsa44-ed25519`, cannot encrypt files, because they are signature keys. Use an age PQ key for Vaultix, and keep the OpenSSH key for the SSH server.
+ `edit` writes an unchanged file only if an older key in the identity file decrypted it. If you change only `extraRecipients`, change the content of each file to encrypt it again.
