# Pure Nix Configuration


> [!NOTE]
> If you completed setup with flake-parts' [flakeModule](./flake-module.md), you can skip this section and jump to [nixos module setup](nixos-option.md)


The option is identical to [flakeModule](./flake-module.md), but different way to perform nix app producing.


```nix
vaultix = inputs.vaultix.configure {

  # identical with flake-parts way
  nodes = self.nixosConfigurations;
  identity = self + "/age-yubikey-identity-deadbeef.txt.pub";
  extraRecipients = [ ];
  extraPackages = [ ];
  pinentryPackage = null;
  cache = "./secret/.cache";
  # generating `outputs.vaultix.app.${system}.*`
  systems = ["x86_64-linux","aarch64-linux"];
};
```

> [!CAUTION]
> Do not put a plaintext private key in your flake directory. Nix can copy the flake source, including this file, to the **globally readable** Nix store of your machine and of every host you deploy. Only use a file in the flake, such as `./identity.txt` or `self + "/identity.txt"`, if the key is on a hardware token such as a YubiKey, or is protected with a strong passphrase. Otherwise, use a quoted absolute path such as `"/home/me/key"`.
>
> Always quote an absolute path here. Unlike the flakeModule, this method copies an unquoted path such as `/home/me/key` to the Nix store if you evaluate with `--impure`.

---

Overview of flake in this configuration:

```nix
{
  description = "An Example";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    vaultix.url = "github:milieuim/vaultix";
  };

  outputs = { self, nixpkgs, vaultix, ... }@inputs: {
    nixosConfigurations.my-nixos = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";

      specialArgs = {
        inherit self;
      };

      modules = [
        inputs.vaultix.nixosModules.default
        ./configuration.nix
      ];
      # ...
    };
    vaultix = vaultix.configure {
    
      # identical with flakeModule way
      nodes = self.nixosConfigurations;
      identity = self + "/age-yubikey-identity-deadbeef.txt.pub";
      extraRecipients = [ ];
      extraPackages = [ ];
      pinentryPackage = null;
      cache = "./secret/.cache";
    };
  };
}
```
