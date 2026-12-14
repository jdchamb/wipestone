# Wipestone: Plug-and-Play NixOS Drive Sanitization Appliance

A declarative NixOS service module providing fail-closed hotplug drive sanitization (`udev` + templated `wipestone-disk@%k.service`), SMART health pre-screening, persistent Certificates of Media Sanitization, an operator CLI (`wipestone-ctl`), and a native GTK4 / Libadwaita desktop GUI (`wipestone-gui`).

Part of the bare-metal `*stone` toolkit alongside [`bootstone`](https://github.com/jdchamb/bootstone) and [`netstone`](https://github.com/jdchamb/netstone).

## Safety Guardrails (Fail-Closed)

1. **Disarmed by Default:** Requires explicit manual arming (`sudo wipestone-ctl arm [minutes]`) with automatic expiry via `/run/wipestone-armed`.
2. **System Disk Protection:** Walks all backing block devices for `/`, `/boot`, `/boot/efi`, `/nix`, `/nix/store`, and `/var` (including partitions, LUKS, LVM, and MDRAID) and refuses to touch them.
3. **Mount, Swap & Array Protection:** Refuses any disk with active mounts, swap, or `zfs_member` / `linux_raid_member` signatures.
4. **Transport Bus Filtering:** Defaults to `restrictToBus = "usb"` so internal SATA/NVMe drives are excluded unless explicitly permitted.
5. **SMART Pre-Screening & Registry:** Detects failing drives (fast header nuke + `DESTROY-EWASTE` flag) and tracks wiped serial numbers in `/var/log/wipestone/registry.tsv` to skip recently wiped drives.

## Usage in a NixOS Flake

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    wipestone.url = "github:jdchamb/wipestone";
    wipestone.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, wipestone, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        wipestone.nixosModules.default
        {
          services.wipestone = {
            enable = true;
            restrictToBus = "usb";   # "usb" | "sata" | "nvme" | null
            wipeMethod = "zero";     # "quick-discard" | "zero" | "dod"
            skipRecentlyWipedHours = 24;
            soundAlerts = true;
            defaultArmMinutes = 30;
            logDir = "/var/log/wipestone";
          };
        }
      ];
    };
  };
}
```

## Operator Commands

```bash
wipestone-gui                        # Launch GTK4 / Libadwaita control panel
sudo wipestone-ctl arm 30            # Arm hotplug wiper for 30 minutes
sudo wipestone-ctl disarm            # Immediately disarm hotplug wiper
wipestone-ctl status                 # Show armed state, config & attached disks
wipestone-ctl dry-run /dev/sdX       # Test all safety gates (0 bytes written)
wipestone-ctl health                 # Probe SMART health across attached disks
wipestone-ctl watch                  # Live btop-style telemetry monitor
wipestone-ctl history                # View sanitized drive serial registry
```
