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

For age public key, generate one using `rage-keygen -pq ...` or `age-keygen -pq ...` and copy the public key from the console output. Note that it's better to generate post-quantum keys to protect your secrets from the *harvest now, decrypt later* attack. Using classic keys is no longer recommended, see [here](https://age-encryption.org/pq-warning) for more information.

For ssh public key, get it of remote machine by: `ssh-keyscan ip`. Supports `ed25519` and `rsa` type. You could find it in `/etc/ssh/` near host ssh private key, with `.pub` suffix. However, encrypting to ssh keys is no longer recommended.

This could be either literal string or path, the previous one is more recommended.


### hostKeys

+ type: `{ path: str, type: str }`
+ default: `config.services.openssh.hostKeys`

This **shouldn't** be manually modify unless you exactly know what you're doing.

It's identical with `services.openssh.hostKeys`.

Host private ssh key (identity) path that used for decrypting secrets while deploying or activating.

format:

```nix
[
  {
    path = "/path/to/ssh_host_ed25519_key";
    type = "ed25519";
  }
  {
    path = "/path/to/age_host_key"
    type = "age";
  }
]
```

### hostIdentifier (read only)

+ type: `str`
+ default: `config.networking.hostName`
+ readonly

Used as cache directory suffix.
