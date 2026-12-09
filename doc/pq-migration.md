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
+ For a YubiKey, get [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) 0.6.0 or later. Earlier versions cannot make PQ identities.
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

The commands in this section are examples, not a script. Read the comments, change the file names, paths, and `x86_64-linux` for your setup, and run the commands one at a time.

1. Generate a PQ administrator key, and put it **above** the old key in your identity file. Vaultix decrypts with every key in the file, and [edit](./nix-apps.md#edit) encrypts to the first `AGE-SECRET-KEY-` line. Keep the old key in the file until step 5.

   In these examples, `identity.txt` or `identity.age` is the file that `vaultix.identity` points to.

   For an identity file without a passphrase:

   ```bash
   # Generate the PQ key in a new file that only you can read.
   age-keygen -pq -o identity-new.txt

   # Add the old key below the PQ key.
   cat identity.txt >> identity-new.txt

   # Show only the type of each key. The PQ key must come first, then the old key:
   #   AGE-SECRET-KEY-PQ-1
   #   AGE-SECRET-KEY-1
   grep -oE '^AGE-SECRET-KEY-(PQ-)?1' identity-new.txt

   # If the order is correct, replace the old identity file.
   mv identity-new.txt identity.txt
   ```

   For a passphrase-protected identity file:

   ```bash
   # Generate the PQ key. A shell variable keeps it off the disk.
   new_key=$(age-keygen -pq)

   # Decrypt the old key. This asks for the old passphrase.
   old_key=$(age -d identity.age)

   # Encrypt both keys, with the PQ key first. This asks for a new passphrase.
   printf '%s\n' "$new_key" "$old_key" | age -p -o identity-new.age

   # Make the new file readable only by you.
   chmod 600 identity-new.age

   # Show only the type of each key. The PQ key must come first, then the old key:
   #   AGE-SECRET-KEY-PQ-1
   #   AGE-SECRET-KEY-1
   age -d identity-new.age | grep -oE '^AGE-SECRET-KEY-(PQ-)?1'

   # If the order is correct, replace the old identity file.
   mv identity-new.age identity.age

   # Remove the plaintext keys from the shell.
   unset new_key old_key
   ```

   For an SSH key, use a new identity file, because an identity file cannot contain an age key and an SSH key together:

   ```bash
   # Generate the PQ key in a new file that only you can read.
   # To protect it with a passphrase: age-keygen -pq | age -p -o identity-new.age
   age-keygen -pq -o identity-new.txt
   ```

   Set `vaultix.identity` to the path of the new file. Keep the SSH key, because step 3 needs it.

   For a YubiKey, generate a PQ identity in a free slot, and use a new identity file for it. Keep the old identity in its slot until step 5:

   ```bash
   # Show which PIV slots are in use. ykman is in nixpkgs#yubikey-manager.
   # The plugin uses the retired slots 82 to 95, and numbers them 1 to 20: slot 84 is 3.
   ykman piv info

   # Generate a hybrid PQ identity in a free slot, here 3. The plugin refuses a slot that is in use.
   # The identity file contains no private key. It tells age which YubiKey and slot to use.
   # The PIN policy also protects a part of the PQ key, so use "once" or "always", not "never".
   # With a cached touch, one touch is valid for 15 seconds of decryption.
   age-plugin-yubikey --generate --slot 3 --type tagpq --pin-policy once --touch-policy cached > yubikey-pq-identity.txt

   # Show the new recipient. It must start with age1tagpq1.
   age-plugin-yubikey --list --slot 3
   ```

   Set `vaultix.identity` to the path of the new identity file. `edit` and `renc` must find age-plugin-yubikey 0.6.0 or later in your `PATH` or in [extraPackages](./flake-module.md#extrapackages). Keep the old identity file, because step 3 needs it.

   For other plugin keys, check whether the plugin can make PQ keys. Vaultix has been tested only with the PQ identities of age-plugin-yubikey.

2. Replace each key in `extraRecipients` with a PQ public key. Each backup holder runs `age-keygen -pq -o backup.key` and sends you the output of `age-keygen -y backup.key`.

   ```nix
   flake.vaultix.extraRecipients = [ "age1pq1..." ];
   ```

   If any key stays classic, `edit` fails with `Cannot combine post-quantum and non-post-quantum recipients`.

3. Re-encrypt each secret. Open it with `edit` and save it without changes. Because the old key decrypted the file, `edit` writes it again for the new keys. Do this for every source `.age` file:

   ```bash
   # VISUAL=true runs the command `true` as the editor. It exits without a change.
   # Remove it to see the secret in your own editor.
   VISUAL=true nix run .#vaultix.app.x86_64-linux.edit -- ./secrets/example.age
   ```

   If your old key is an SSH key or a YubiKey identity, use age from Bash to decrypt with the old key and encrypt to the new recipients:

   ```bash
   # Save your new public key.
   # For a passphrase-protected file: age -d identity-new.age | age-keygen -y > recipients.txt
   # For a YubiKey: age-plugin-yubikey --list --slot 3 > recipients.txt
   age-keygen -y identity-new.txt > recipients.txt

   # Add each key in extraRecipients. Skip this if the list is empty.
   echo 'age1pq1...' >> recipients.txt

   # Decrypt with the SSH key, and encrypt to the new keys. The plaintext stays off the disk.
   # For a YubiKey, use the old identity file instead of ~/.ssh/id_ed25519.
   age -d -i ~/.ssh/id_ed25519 ./secrets/example.age | age -R recipients.txt -o example-new.age

   # Run this immediately after the pipeline to check both age exit codes.
   printf '%s\n' "${PIPESTATUS[@]}"
   ```

   Once both exit codes are `0`, verify that the new identity can decrypt the new file:

   ```bash
   # Discard the plaintext. Use identity-new.age if you protected the key with a passphrase.
   # For a YubiKey, use yubikey-pq-identity.txt.
   age -d -i identity-new.txt example-new.age > /dev/null
   ```

   Replace the old file only after that check succeeds:

   ```bash
   mv example-new.age ./secrets/example.age
   ```

4. Make sure that every source file uses PQ encryption:

   ```bash
   # The output must contain "This file uses post-quantum encryption".
   age-inspect ./secrets/example.age
   ```

5. Remove the old key from your identity file. In a file without a passphrase, delete the `AGE-SECRET-KEY-1` line. If your old key is an SSH key or a YubiKey identity, it is not in the new file, so there is nothing to remove.

   For a passphrase-protected identity file:

   ```bash
   # Decrypt the keys into a shell variable. This asks for the passphrase.
   keys=$(age -d identity.age)

   # Keep only the PQ key, and encrypt it. This asks for a new passphrase.
   printf '%s\n' "$keys" | grep '^AGE-SECRET-KEY-PQ-1' | age -p -o identity-new.age

   # Make the new file readable only by you.
   chmod 600 identity-new.age

   # Show only the type of each key. Only the PQ key must remain:
   #   AGE-SECRET-KEY-PQ-1
   age -d identity-new.age | grep -oE '^AGE-SECRET-KEY-(PQ-)?1'

   # If the output is correct, replace the identity file.
   mv identity-new.age identity.age

   # Remove the plaintext keys from the shell.
   unset keys
   ```

   Anyone who has the old key can read the old ciphertexts in your Git history. Keep it as safe as before, or destroy it.

6. Re-encrypt the host caches, add the changes to Git, and deploy:

   ```bash
   # Encrypt the secrets for every host again, because the source files changed.
   nix run .#vaultix.app.x86_64-linux.renc

   # Add the source files and the host caches. Nix does not see files that Git does not track.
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
+ YubiKeys cannot do ML-KEM operations yet. For a hybrid identity, age-plugin-yubikey keeps the P-256 private key on the YubiKey, but stores the ML-KEM private key in a PIV data object, and your computer reads it to decrypt. With the PIN policy `once` or `always`, this key is encrypted with a key that the YubiKey gives only after you enter the PIN. With `never`, it is not encrypted. Touch does not protect it. Someone who reads this key, for example on a computer that the YubiKey was connected to, then needs to break only P-256. For more information, see [hybrid key storage](https://github.com/str4d/age-plugin-yubikey/blob/v0.6.0/README.md#hybrid-key-storage).
+ `edit` writes an unchanged file only if an older key in the identity file decrypted it. If you change only `extraRecipients`, change the content of each file to encrypt it again.
