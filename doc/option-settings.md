# Settings
Literally.


<div id="dd"></div>

### decryptedDir

+ type: `string of absolute path`
+ default: `/run/vaultix`

Folder where secrets are symlinked to.

### decryptedDirForUser

+ type: `string of absolute path`
+ default: `/run/vaultix-for-user`

Same as above, but for secrets and templates that required by user, which means needs to be initialize before user born.


<div id="dmp"></div>

### decryptedMountPoint

+ type: `string of absolute path`
+ default: `/run/vaultix.d`

Path str with no trailing slash

Where secrets are created before they are symlinked to `vaultix.settings.decryptedDir`

Vaultix use this machenism to implement atomic manage, like other secret managing schemes.

It decrypting secrets into this directory, with generation number like `/run/vaultix.d/1`, then symlink it to `decryptedDir`.

### hostPubkey

+ type: `(string of pubkey) or (path of pubkey file)`

example:

```nix
hostPubkey = "age1pq1....."
# or
hostPubkey = ./age_host_key.pub # no one like this i think
```

age or ssh public key of the hostKey. This is different from every host, since each generates host key while initial booting.

For age public key, generate one using `rage-keygen --pq ...` or `age-keygen -pq ...` and copy the public key from the console output. Note that it's better to generate post-quantum keys to protect your secrets from the *harvest now, decrypt later* attack. Using classic keys is no longer recommended, see [here](https://age-encryption.org/pq-warning) for more information. To move an existing host to a PQ key, see [Migrate a host](./pq-migration.md#migrate-a-host).

For ssh public key, get it of remote machine by: `ssh-keyscan ip`. Supports `ed25519` and `rsa` type. You could find it in `/etc/ssh/` near host ssh private key, with `.pub` suffix. However, encrypting to ssh keys is no longer recommended.

This could be either literal string or path, the previous one is more recommended.


### hostKeys

+ type: `list of ({ path: str, type: str } or str or path)`
+ default: `config.services.openssh.hostKeys`

Host private keys (identities) that Vaultix uses to decrypt secrets during activation.

By default, Vaultix uses the SSH host keys from `services.openssh.hostKeys`. This is sufficient when [hostPubkey](#hostpubkey) is an `ssh-ed25519` or `ssh-rsa` key. Set this option when `hostPubkey` is an age public key.

Each item has these attributes:

+ `path`: absolute path to the private key on the host.
+ `type`: `"ed25519"`, `"rsa"` or `"age"`. The default is `"age"`.

Vaultix ignores other attributes, such as `bits` in `services.openssh.hostKeys`. A string or path item is a shorthand for `{ path = item; type = "age"; }`.

example:

```nix
hostKeys = [
  {
    path = "/etc/ssh/ssh_host_ed25519_key";
    type = "ed25519";
  }
  {
    path = "/var/lib/vaultix/age_host_key";
    type = "age";
  }
];
# or, for an age host key only
hostKeys = [ "/var/lib/vaultix/age_host_key" ];
```

> [!NOTE]
> Setting this option replaces the default list. It does not merge with `services.openssh.hostKeys`, and it does not change the host keys that sshd uses. To keep the SSH host keys, append the age host key to them:
>
> ```nix
> hostKeys = config.services.openssh.hostKeys ++ [ "/var/lib/vaultix/age_host_key" ];
> ```

During activation, Vaultix selects the keys by the type of `hostPubkey`:

+ `ssh-ed25519`: items with `type = "ed25519"`.
+ `ssh-rsa`: items with `type = "rsa"`.
+ an age public key, including post-quantum, X25519 and plugin recipients: items with `type = "age"`.

Vaultix ignores the other items. If Vaultix cannot read or parse a selected key, it logs an error and skips that key. If no selected key is usable, activation fails and the error lists the configured types. If more than one key is usable, Vaultix tries them in list order on the first secret, then uses the key that worked for the remaining secrets.

Vaultix reads these keys only during activation. A build does not check them.

Keep the private key on the host and write `path` as a string. If you write a Nix path to a key in your configuration repository, Nix copies the key into the Nix store, which is **globally readable**.

For an age plugin identity, such as `age-plugin-tpm`, add the plugin package to `vaultix.extraPackages`.

### hostIdentifier (read only)

+ type: `str`
+ default: `config.networking.hostName`
+ readonly

Used as cache directory suffix.
