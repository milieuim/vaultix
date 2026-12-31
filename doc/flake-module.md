## flakeModule Options

> [!NOTE]
> If you don't like flake-parts, you could skip to another choice without flake-level option type check: [pure nix](./pure-nix-config.md)


This is a flake module configuration, it should be written in your flake top-level or in flake module.

You could find the full definition [here](https://github.com/milieuim/vaultix/blob/main/flake-module.nix)

---

First of all, import the vaultix flake module, and add basic vaultix configs:

```nix
#...

flake-parts.lib.mkFlake { inherit inputs; } (
  { ... }:
  {
    systems = [ "x86_64-linux" "aarch64-linux" ];

    # import the flake module
    imports = [ inputs.vaultix.flakeModules.default ];

    flake = {

      # add vaultix flake-level config
      vaultix = {
        # extraRecipients = [ ];                 # default, optional
        # cache = "./secrets/cache";             # optional override
        # defaultSecretDirectory = "./secrets";  # default, optional
        # nodes = self.nixosConfigurations;      # default, optional
        identity = "/path/to/age-yubikey-identity-deadbeef.txt";
      };
    };

    perSystem = { pkgs, ... }: {
      vaultix = {
        # Optional plugin for a YubiKey. The default is [ ].
        # extraPackages = [ pkgs.age-plugin-yubikey ];
        # Optional pinentry program. The default is null.
        # pinentryPackage = pkgs.pinentry-qt;
      };
    };
  });
# ...
```

### nodes

+ type: `typeOf nixosConfigurations`

NixOS systems that allow vaultix to manage. Generally pass `self.nixosConfigurations` will work, if you're using framework like `colmena` that produced unstandard system outputs, you need manually conversion, there always some way. For example, for `colmena`:

```nix
nodes = inherit ((colmena.lib.makeHive self.colmena).introspect (x: x)) nodes;
```


### identity

+ type: `string or path`

Age identity file.

See [cheatsheet](https://milieuim.github.io/vaultix/cheat-sheet.html#generate-new-identity) for generating new.

Supports age native secrets (recommend protected with passphrase), this could be a:

+ **string (Recommend)**, of **absolute path** to your local age identity. Thus it can avoid loading identity to nix store.

+ **path**, relative to your age identity in your configuration repository. Note that this will copy your identity file into nix store, with **Global READABLE**.

> [!CAUTION]  
> Do not put a plaintext private key in your flake directory. Nix can copy the flake source, including this file, to the **globally readable** Nix store of your machine and of every host you deploy. Only use a file in the flake, such as `./identity.txt` or `self + "/identity.txt"`, if the key is on a hardware token such as a YubiKey, or is protected with a strong passphrase. Otherwise, use a quoted absolute path such as `"/home/me/key"`.


This is *the identity* that could decrypt all of your secret, take care of it.

An identity file can contain more than one key. Vaultix tries each key in file order to decrypt a secret. [edit](/vaultix/nix-apps.html#edit) encrypts to only one key: the first `AGE-SECRET-KEY-` line, or a plugin key if the file has no such line.

To move to a post-quantum (PQ) key, put the new `AGE-SECRET-KEY-PQ-1...` line above the old key. For a YubiKey, use a new identity file for a PQ identity from age-plugin-yubikey 0.6.0 or later. For all steps, see [Migrate to Post-Quantum Keys](./pq-migration.md).

> Every `path` type variable in your nix configuration will load file to nix store, eventually shows as string of absolute path to nix store.
> The exception is an `identity` outside your flake: Vaultix does not copy it, and reads it when you run `edit` or `renc`.

example:

```
"/path/to/age-yubikey-identity-7d5d5540.txt.pub" # outside your flake, not copied to the nix store
./age-yubikey-identity-7d5d5540.txt.pub          # in your flake, copied to the nix store
"/path/to/age-private-key"
```

The [Yubikey PIV](https://developers.yubico.com/yubico-piv-tool/YubiKey_PIV_introduction.html) identity with plugin provided better security, but the decryption speed (at re-encryption and edit stage) will depend on your yubikey device.

Since it inherited great compatibility of `age`, you could use [yubikey](https://github.com/str4d/age-plugin-yubikey). Feel free to test other plugins like [age tpm](https://github.com/Foxboron/age-plugin-tpm). 



### extraRecipients

+ type: `list of string`

Age recipients that used as backup keys. Any of them can decrypt all secrets, just like the identity, making them equally critical as [identity](#identity).

> [!WARNING]
> `edit` encrypts each source `.age` file to the public key derived from `identity`
> and every key in `extraRecipients`. Use either all post-quantum (PQ) or all
> non-PQ recipients for that file. A mixed set causes `edit` to fail when saving.

This option only takes effect after you finish [editing](/vaultix/nix-apps.html#edit) the secret file.
In other words, changes to this value will not dynamically propagate to existing secrets.
A single-line command to update all secrets globally with this option is currently unsupported

### extraPackages

Set `perSystem.vaultix.extraPackages` to a list of packages to prepend to
`PATH` for `edit` and `renc`. The default is `[ ]`. For a YubiKey, include
`pkgs.age-plugin-yubikey` on the system where you run these commands.

### pinentryPackage

Set `perSystem.vaultix.pinentryPackage` to a package to have `edit` and `renc`
set `PINENTRY_PROGRAM` to its main executable. The default is `null`, which
leaves the environment variable unchanged.

### Migrating flake-level packages

`flake.vaultix.extraPackages` and `flake.vaultix.pinentryPackage` still work
but emit a deprecation warning when the apps are evaluated. Move each setting
into `perSystem.vaultix` and use the `pkgs` argument for that system. Keep
`identity` and `nodes` under `flake.vaultix`.

Each per-system setting overrides its flake-level default independently.
An explicit `[ ]` clears the inherited package list and `null` disables the
inherited pinentry setting. The NixOS module's `vaultix.extraPackages` and
[the pure Nix interface](./pure-nix-config.md) are unchanged.

### cache

A path relative to the flake root for secrets re-encrypted for each host.
By default, the cache lives under `defaultSecretDirectory`. With the standard
settings this is `"./secrets/cache"`. Setting `defaultSecretDirectory` to
`"./nix/secrets"` moves the default to `"./nix/secrets/cache"`.

If you use a custom secret directory and want to keep an existing cache at
`"./secrets/cache"`, set `cache = "./secrets/cache";` explicitly.

> [!TIP]  
> This directory was automatic created at specified location after first [renc](/vaultix/nix-apps.html#renc), and it should be added to git before deploying.

### defaultSecretDirectory

**String** of path that relative to flake root, default is `"./secrets"`, used as default path prefix of secret. e.g.

```nix
  defaultSecretDirectory = "./secrets";
```

then below two will considered equivalent:

```nix
  vaultix.secrets.foo = { };
```

```nix
  vaultix.secrets.foo = { file = "./secrets/foo.age"; };
```

---

The following example uses the same plugin and pinentry program on both systems.

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    vaultix.url = "github:milieuim/vaultix";
  };
  outputs =
    inputs@{
      flake-parts,
      vaultix,
      self,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } ({ withSystem, ... }:
    {
      imports = [ vaultix.flakeModules.default ];
      systems = [ "x86_64-linux" "aarch64-linux" ];

      perSystem = { pkgs, ... }: {
        vaultix = {
          extraPackages = [ pkgs.age-plugin-yubikey ];
          pinentryPackage = pkgs.pinentry-qt;
        };
      };

      flake = {
        vaultix = {
          nodes = self.nixosConfigurations;
          identity = "/path/to/identity";
          cache = "./secrets/cache";
          defaultSecretDirectory = "./secrets";
        };
        nixosConfigurations = {
          tester = withSystem "x86_64-linux" ({system,...}:
            with inputs.nixpkgs;
            lib.nixosSystem {
              inherit system;
              specialArgs = {
                inherit self; # or inputs
              };
              modules = [
                vaultix.nixosModules.default
                ./configuration.nix
              ];
            }
          );
        };
      };
    });
}
```
