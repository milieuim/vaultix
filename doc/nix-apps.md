# Nix Apps

Provided user friendly cli interface, feel free to set shell alias:


## renc

This is needed every time the host key or secret content changed.

The wrapped vaultix will decrypt cipher content to plaintext and encrypt it with target host public key, finally stored in `cache`.

```bash
nix run .#vaultix.app.x86_64-linux.renc
```

## edit

This will decrypt and open file with `$EDITOR`. Will encrypt it after editing finished.

If you do not change the content, `edit` does not write the file. There is one exception: if an older key in the identity file decrypted the file, `edit` writes it again for the current keys. See [Migrate to Post-Quantum Keys](./pq-migration.md).

```bash
nix run .#vaultix.app.x86_64-linux.edit -- ./secrets/some.age
```

