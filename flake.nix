{
  description = "Wipestone: Plug-and-Play NixOS Drive Sanitization & SMART Health Appliance";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      linuxSystems = [ "x86_64-linux" "aarch64-linux" ];
      forLinuxSystems = nixpkgs.lib.genAttrs linuxSystems;
    in
    {
      nixosModules = {
        wipestone = import ./nix/module.nix;
        default = self.nixosModules.wipestone;
      };

      checks = forLinuxSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          evalHost = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                boot.loader.grub.enable = false;
                fileSystems."/" = {
                  device = "/dev/null";
                  fsType = "ext4";
                };
                services.wipestone = {
                  enable = true;
                  restrictToBus = "usb";
                  wipeMethod = "zero";
                };
                system.stateVersion = "24.11";
              }
            ];
          };
          evalDisabled = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                boot.loader.grub.enable = false;
                fileSystems."/" = {
                  device = "/dev/null";
                  fsType = "ext4";
                };
                services.wipestone.enable = false;
                system.stateVersion = "24.11";
              }
            ];
          };
        in
        {
          module-eval = pkgs.runCommand "wipestone-module-eval" { } ''
            echo "Enabled toplevel: ${builtins.unsafeDiscardStringContext evalHost.config.system.build.toplevel.drvPath}" > $out
            echo "Disabled toplevel: ${builtins.unsafeDiscardStringContext evalDisabled.config.system.build.toplevel.drvPath}" >> $out
          '';
        }
      );
    };
}
