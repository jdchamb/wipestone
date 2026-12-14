# ==============================================================================
# NIXOS SERVICE MODULE: nix/module.nix (services.wipestone)
# ==============================================================================
#
# ROLE & ARCHITECTURE (Track 14 — Plug-and-Play Drive Sanitization Appliance):
#   Declarative NixOS hotplug drive-sanitization engine triggered by udev and
#   executed via a hardened templated systemd unit ('wipestone-disk@%k.service').
#
#   IRONCLAD SAFETY GUARDRAILS (Fail-Closed):
#     1. Inactive by default: Requires explicit manual arming via
#        'sudo wipestone-ctl arm [minutes]' (writes expiry epoch to
#        /run/wipestone-armed with automatic expiration).
#     2. Strict system-disk protection: Resolves all parent disks backing /,
#        /boot, /boot/efi, /nix, /nix/store, and /var and refuses to touch them.
#     3. Refuses any disk with active mounts, active swap, or ZFS/RAID members.
#     4. Optional transport filter ('restrictToBus = "usb"' by default so
#        internal SATA/NVMe drives cannot be wiped unless explicitly permitted).
#     5. Multi-stage sanitization: NVMe Crypto Erase -> SATA/SSD TRIM discard ->
#        HDD zero-fill / DoD multi-pass via shred/nwipe, with persistent
#        Certificates of Destruction written to /var/log/wipestone/.
#
#   OPERATOR CLI:
#     sudo wipestone-ctl arm [minutes]   # Arm hotplug wiper (default 30 min)
#     sudo wipestone-ctl disarm          # Immediately disarm hotplug wiper
#     wipestone-ctl status               # Show armed state, config & disks
#     wipestone-ctl dry-run /dev/sdX     # Test all safety gates (0 bytes written)
#     wipestone-ctl logs                 # Follow live wipe logs & certificates
# ==============================================================================

{ config, lib, pkgs, ... }:

let
  cfg = config.services.wipestone;

  busFilter = if cfg.restrictToBus == null then "" else cfg.restrictToBus;
  beepBin = if pkgs.stdenv.hostPlatform.isx86_64 then "${pkgs.beep}/bin/beep" else "";

  # ----------------------------------------------------------------------------
  # Hardened Drive Validation & Multi-Stage Sanitization Worker
  # ----------------------------------------------------------------------------
  wipestoneWorker = pkgs.writeShellScriptBin "wipestone-disk" ''
    set -euo pipefail

    export PATH="${lib.makeBinPath ([
      pkgs.coreutils
      pkgs.util-linux
      pkgs.gnugrep
      pkgs.gawk
      pkgs.nvme-cli
      pkgs.nwipe
      pkgs.smartmontools
      pkgs.systemd
    ] ++ lib.optionals pkgs.stdenv.hostPlatform.isx86_64 [ pkgs.beep ])}:$PATH"

    ARM_FILE="/run/wipestone-armed"
    MODE_FILE="/run/wipestone-mode"
    LOG_DIR="${cfg.logDir}"
    REGISTRY_FILE="${cfg.logDir}/registry.tsv"
    SKIP_RECENT_HOURS="${toString cfg.skipRecentlyWipedHours}"
    RESTRICT_BUS="${busFilter}"
    WIPE_METHOD="${cfg.wipeMethod}"
    if [ -f "$MODE_FILE" ]; then
      RUNTIME_MODE="$(cat "$MODE_FILE" 2>/dev/null | tr -d '[:space:]' || true)"
      case "$RUNTIME_MODE" in
        quick-discard|zero|dod) WIPE_METHOD="$RUNTIME_MODE" ;;
      esac
    fi
    SOUND_ALERTS="${if cfg.soundAlerts then "1" else "0"}"
    BEEP_BIN="${beepBin}"

    DRY_RUN=0
    FORCE_WIPE=0
    while [ $# -gt 0 ]; do
      case "''${1:-}" in
        --dry-run) DRY_RUN=1; shift ;;
        --force)   FORCE_WIPE=1; shift ;;
        *)         break ;;
      esac
    done

    RAW_DEV="''${1:-}"
    if [ -z "$RAW_DEV" ]; then
      echo "Usage: wipestone-disk [--dry-run] [--force] <devname|/dev/sdX>" >&2
      exit 1
    fi
    if [ -f "/run/wipestone-force-$(basename "$RAW_DEV")" ]; then
      FORCE_WIPE=1
      rm -f "/run/wipestone-force-$(basename "$RAW_DEV")"
    fi
    MANUAL_TRIGGER=0
    if [ -f "/run/wipestone-manual-$(basename "$RAW_DEV")" ]; then
      MANUAL_TRIGGER=1
      rm -f "/run/wipestone-manual-$(basename "$RAW_DEV")"
    fi

    DEV_NAME="$(basename "$RAW_DEV")"
    DEV_PATH="/dev/$DEV_NAME"

    sound_signal() {
      [ "$SOUND_ALERTS" = "1" ] || return 0
      [ "$DRY_RUN" = "1" ] && return 0
      local kind="$1"
      if [ -n "$BEEP_BIN" ] && [ -x "$BEEP_BIN" ]; then
        case "$kind" in
          start)   "$BEEP_BIN" -f 880 -l 150 2>/dev/null || true ;;
          success) "$BEEP_BIN" -f 880 -l 120 -n -f 1320 -l 220 2>/dev/null || true ;;
          error)   "$BEEP_BIN" -f 330 -l 200 -r 3 -d 100 2>/dev/null || true ;;
        esac
      else
        printf '\a' >/dev/console 2>/dev/null || true
      fi
    }

    fail_safe() {
      echo "[WIPESTONE BLOCKED] $DEV_PATH: $1" >&2
      sound_signal error
      exit 0
    }

    # --- GATE 1: Explicit Armed State & Expiry ---
    if [ "$DRY_RUN" -eq 0 ] && [ "$MANUAL_TRIGGER" -eq 0 ]; then
      if [ ! -f "$ARM_FILE" ]; then
        echo "[WIPESTONE DISARMED] Ignoring hotplug event for $DEV_PATH (not armed)."
        exit 0
      fi
      EXPIRES_AT="$(cat "$ARM_FILE" 2>/dev/null || echo 0)"
      NOW_EPOCH="$(date +%s)"
      if ! [[ "$EXPIRES_AT" =~ ^[0-9]+$ ]] || [ "$NOW_EPOCH" -gt "$EXPIRES_AT" ]; then
        rm -f "$ARM_FILE"
        echo "[WIPESTONE EXPIRED] Arm timer expired; disarmed and ignoring $DEV_PATH."
        exit 0
      fi
    fi

    # --- GATE 2: Whole Physical Block Device Only ---
    if [ ! -b "$DEV_PATH" ]; then
      fail_safe "Not a valid block device."
    fi

    DEV_TYPE="$(lsblk -dn -o TYPE "$DEV_PATH" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ "$DEV_TYPE" != "disk" ]; then
      fail_safe "Device type is '$DEV_TYPE' (only whole 'disk' devices are eligible)."
    fi

    DEV_BYTES="$(lsblk -bdn -o SIZE "$DEV_PATH" 2>/dev/null | tr -d '[:space:]' || echo 0)"
    if ! [[ "$DEV_BYTES" =~ ^[0-9]+$ ]] || [ "$DEV_BYTES" -le 0 ]; then
      fail_safe "Device reports 0 bytes (empty card reader / no media inserted)."
    fi

    case "$DEV_NAME" in
      loop*|zram*|ram*|dm-*|sr*|fd*|nbd*|mtd*)
        fail_safe "Virtual/optical/device-mapper device '$DEV_NAME' is strictly excluded."
        ;;
    esac

    # --- GATE 3: Transport Bus Restriction ---
    DEV_TRAN="$(lsblk -dn -o TRAN "$DEV_PATH" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "$RESTRICT_BUS" ] && [ "$DEV_TRAN" != "$RESTRICT_BUS" ]; then
      fail_safe "Transport bus is '$DEV_TRAN' (restricted to '$RESTRICT_BUS')."
    fi

    # --- GATE 4: Protected System Disks (/, /boot, /boot/efi, /nix, /nix/store, /var) ---
    is_protected_disk() {
      local candidate="$1"
      local mnt src disk
      for mnt in / /boot /boot/efi /nix /nix/store /var; do
        src="$(findmnt -n -o SOURCE "$mnt" 2>/dev/null || true)"
        [ -z "$src" ] && continue
        # Strip subvolume suffix like /dev/nvme0n1p2[/nix]
        src="''${src%%\[*}"
        [ -b "$src" ] || continue
        # Walk up all backing block devices (handles partitions, LUKS, LVM, MDRAID)
        while IFS= read -r disk; do
          [ "$disk" = "$candidate" ] && return 0
        done < <(lsblk -s -nr -o NAME,TYPE "$src" 2>/dev/null | awk '$2 == "disk" { print $1 }')
      done
      return 1
    }

    if is_protected_disk "$DEV_NAME"; then
      fail_safe "Device backs a protected system mount (/, /boot, /nix, or /var)."
    fi

    # --- GATE 5: Active Mounts or Swap on Disk or Any Child Partition ---
    ACTIVE_MOUNTS="$(lsblk -nr -o MOUNTPOINTS "$DEV_PATH" 2>/dev/null | grep -v '^[[:space:]]*$' || true)"
    if [ -n "$ACTIVE_MOUNTS" ]; then
      fail_safe "Device or child partition has active mount/swap: $(echo "$ACTIVE_MOUNTS" | tr '\n' ' ')"
    fi

    # --- GATE 6: ZFS / RAID Member Protection ---
    FSTYPES="$(lsblk -nr -o FSTYPE "$DEV_PATH" 2>/dev/null | grep -v '^[[:space:]]*$' || true)"
    if echo "$FSTYPES" | grep -qE '^(zfs_member|linux_raid_member)$'; then
      fail_safe "Device contains protected ZFS or Linux RAID member signature ($FSTYPES)."
    fi

    # --- GATE 7: Collect Hardware Metadata & Pre-Wipe Health Check ---
    DEV_MODEL="$(lsblk -dn -o MODEL "$DEV_PATH" 2>/dev/null | xargs || echo "Unknown")"
    DEV_SERIAL="$(lsblk -dn -o SERIAL "$DEV_PATH" 2>/dev/null | xargs || echo "Unknown")"
    DEV_SIZE="$(lsblk -dn -o SIZE "$DEV_PATH" 2>/dev/null | xargs || echo "Unknown")"
    DEV_ROTA="$(lsblk -dn -o ROTA "$DEV_PATH" 2>/dev/null | tr -d '[:space:]' || echo "1")"

    # Probe SMART health (tries native, then USB-SATA '-d sat', then USB-NVMe bridges)
    SMART_OUT=""
    for dflag in "" "-d sat" "-d sntjmicron" "-d sntrealtek" "-d sntasmedia"; do
      if OUT="$(smartctl -H -A $dflag "$DEV_PATH" 2>/dev/null)" && echo "$OUT" | grep -qE "(SMART overall-health|SMART Health Status)"; then
        SMART_OUT="$OUT"
        break
      fi
    done

    HEALTH_BADGE="USB-OK (No SMART bridge)"
    if [ -n "$SMART_OUT" ]; then
      VERDICT="UNKNOWN"
      if echo "$SMART_OUT" | grep -qE "(PASSED|SMART Health Status: OK)"; then
        VERDICT="PASSED"
      elif echo "$SMART_OUT" | grep -qE "(FAILED|CRITICAL)"; then
        VERDICT="FAILED"
      fi
      TEMP="$(echo "$SMART_OUT" | awk '/Temperature_Celsius|Current Drive Temperature|Temperature:/ {for(i=1;i<=NF;i++) if($i ~ /^[0-9]+$/ && $i < 120) {print $i"C"; exit}}' || true)"
      REALLOC="$(echo "$SMART_OUT" | awk '/Reallocated_Sector_Ct|Media and Data Integrity Errors/ {print $NF; exit}' || true)"
      WEAR="$(echo "$SMART_OUT" | awk '/Percentage Used:/ {print $3" used"; exit}' || true)"
      DETAILS="$(echo "$VERDICT $TEMP $WEAR" | xargs)"
      if [ "$VERDICT" = "FAILED" ] || { [[ "''${REALLOC:-0}" =~ ^[0-9]+$ ]] && [ "''${REALLOC:-0}" -gt 0 ]; }; then
        HEALTH_BADGE="FAILING ($DETAILS | BadSectors:''${REALLOC:-0})"
      else
        HEALTH_BADGE="HEALTHY ($DETAILS)"
      fi
    fi

    # Determine sanitization plan (failing drives get a 2-second fast header/controller nuke
    # instead of a multi-hour full write that would stall on bad sectors)
    PLAN="shred-1pass-zero"
    if [[ "$HEALTH_BADGE" == FAILING* ]]; then
      PLAN="fast-header-nuke"
    elif [[ "$DEV_NAME" == nvme* ]]; then
      if [ "$WIPE_METHOD" = "dod" ]; then
        PLAN="nwipe-dodshort"
      else
        PLAN="nvme-crypto-erase"
      fi
    elif [ "$WIPE_METHOD" = "quick-discard" ]; then
      PLAN="blkdiscard-trim"
    elif [ "$WIPE_METHOD" = "zero" ]; then
      PLAN="shred-zero-fill"
    elif [ "$WIPE_METHOD" = "dod" ]; then
      PLAN="nwipe-dodshort"
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
      echo "=== WIPESTONE DRY-RUN PASSED (ALL SAFETY GATES CLEAR) ==="
      echo "  Device        : $DEV_PATH"
      echo "  Model         : $DEV_MODEL"
      echo "  Serial        : $DEV_SERIAL"
      echo "  Size          : $DEV_SIZE"
      echo "  Bus / ROTA    : ''${DEV_TRAN:-unknown} / ROTA=$DEV_ROTA"
      echo "  Health Check  : $HEALTH_BADGE"
      echo "  Wipe Method   : $WIPE_METHOD -> selected plan: $PLAN"
      echo "  Result        : ELIGIBLE (0 bytes written in dry-run mode)"
      exit 0
    fi

    # --- GATE 8: Recent-Wipe & Known E-Waste Registry Check (by Serial Number) ---
    STATE_DIR="/run/wipestone-state"
    mkdir -p "$LOG_DIR" "$STATE_DIR"
    chmod 0755 "$STATE_DIR"
    TS_FILE="$(date -u +%Y%m%dT%H%M%SZ)"
    TS_ISO="$(date -u --iso-8601=seconds)"
    NOW_START="$(date +%s)"
    SAFE_SERIAL="$(echo "$DEV_SERIAL" | tr -cd 'A-Za-z0-9._-')"
    [ -z "$SAFE_SERIAL" ] && SAFE_SERIAL="noserial"
    CERT_LOG="$LOG_DIR/wipe-''${TS_FILE}-''${SAFE_SERIAL}-''${DEV_NAME}.log"
    STATE_FILE="$STATE_DIR/''${DEV_NAME}.tsv"

    # Baseline kernel write sectors from /sys/class/block/<dev>/stat (field 7 = 512B sectors written)
    START_SECTORS="$(awk '{print $7}' "/sys/class/block/$DEV_NAME/stat" 2>/dev/null || echo 0)"
    PASSES=1
    [ "$PLAN" = "shred-1pass-zero" ] && PASSES=2
    [ "$PLAN" = "nwipe-dodshort" ] && PASSES=3

    update_state() {
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
        "$DEV_NAME" "$DEV_SIZE" "$DEV_BYTES" "$DEV_MODEL" "$SAFE_SERIAL" \
        "$PLAN" "$PASSES" "$NOW_START" "$START_SECTORS" "$1" "$HEALTH_BADGE" "$CERT_LOG" > "$STATE_FILE.tmp"
      chmod 0644 "$STATE_FILE.tmp"
      mv -f "$STATE_FILE.tmp" "$STATE_FILE"
    }

    if [ "$FORCE_WIPE" -eq 0 ] && [ "$SAFE_SERIAL" != "noserial" ] && [ "$SAFE_SERIAL" != "Unknown" ] && [ -f "$REGISTRY_FILE" ]; then
      LAST_ENTRY="$(awk -F'\t' -v sn="$SAFE_SERIAL" '$1 == sn { line = $0 } END { print line }' "$REGISTRY_FILE" 2>/dev/null || true)"
      if [ -n "$LAST_ENTRY" ]; then
        LAST_EPOCH="$(echo "$LAST_ENTRY" | awk -F'\t' '{print $2}')"
        LAST_STATUS="$(echo "$LAST_ENTRY" | awk -F'\t' '{print $6}')"
        LAST_CERT="$(echo "$LAST_ENTRY" | awk -F'\t' '{print $9}')"
        AGE_SECS="$(( NOW_START - ''${LAST_EPOCH:-0} ))"
        if [ "$AGE_SECS" -lt 3600 ]; then
          AGE_HUMAN="$(( AGE_SECS / 60 ))m ago"
        elif [ "$AGE_SECS" -lt 86400 ]; then
          AGE_HUMAN="$(( AGE_SECS / 3600 ))h $(( (AGE_SECS % 3600) / 60 ))m ago"
        else
          AGE_HUMAN="$(( AGE_SECS / 86400 ))d ago"
        fi

        # 1. Permanently block drives already flagged DESTROY-EWASTE in the registry
        if [ "$LAST_STATUS" = "DESTROY-EWASTE" ]; then
          PLAN="skip-known-ewaste ($AGE_HUMAN)"
          CERT_LOG="''${LAST_CERT:-$CERT_LOG}"
          update_state "KNOWN-EWASTE"
          echo "[WIPESTONE SKIP] $DEV_PATH (SN:$SAFE_SERIAL) was already flagged DESTROY-EWASTE $AGE_HUMAN."
          sound_signal error
          exit 0
        fi

        # 2. Skip drives already wiped within skipRecentlyWipedHours
        COOLDOWN_SECS="$(( SKIP_RECENT_HOURS * 3600 ))"
        if [ "$LAST_STATUS" = "SUCCESS" ] && [ "$COOLDOWN_SECS" -gt 0 ] && [ "$AGE_SECS" -ge 0 ] && [ "$AGE_SECS" -lt "$COOLDOWN_SECS" ]; then
          PLAN="already-wiped ($AGE_HUMAN)"
          CERT_LOG="''${LAST_CERT:-$CERT_LOG}"
          update_state "ALREADY-WIPED"
          echo "[WIPESTONE SKIP] $DEV_PATH (SN:$SAFE_SERIAL) was already wiped $AGE_HUMAN (cert: $CERT_LOG). Use 'sudo wipestone-ctl trigger $DEV_NAME --force' to re-wipe."
          sound_signal success
          exit 0
        fi
      fi
    fi

    # --- GATE 9: Execute Sanitization & Write Certificate of Destruction ---
    update_state "WIPING"

    # Prefix every output line with [dev | size] so multi-drive logs are effortless to read
    exec > >(awk -v tag="[$DEV_NAME | $DEV_SIZE]" '{ print tag, $0; fflush() }' | tee -a "$CERT_LOG") 2>&1
    chmod 0644 "$CERT_LOG" 2>/dev/null || true

    echo "======================================================================"
    echo "CERTIFICATE OF MEDIA SANITIZATION (wipestone)"
    echo "======================================================================"
    echo "Host         : $(hostname -s)"
    echo "Start (UTC)  : $TS_ISO"
    echo "Device       : $DEV_PATH"
    echo "Model        : $DEV_MODEL"
    echo "Serial       : $DEV_SERIAL"
    echo "Size         : $DEV_SIZE"
    echo "Bus / ROTA   : ''${DEV_TRAN:-unknown} / ROTA=$DEV_ROTA"
    echo "Health Check : $HEALTH_BADGE"
    echo "Config Mode  : $WIPE_METHOD"
    echo "Action Plan  : $PLAN"
    echo "----------------------------------------------------------------------"
    if [ -n "$SMART_OUT" ]; then
      echo "--- SMART Health Telemetry ---"
      echo "$SMART_OUT" | grep -E "(SMART overall-health|SMART Health Status|Reallocated_Sector|Current_Pending_Sector|Offline_Uncorrectable|Power_On_Hours|Temperature|Percentage Used|Available Spare|Media and Data Integrity)" || true
      echo "----------------------------------------------------------------------"
    fi

    sound_signal start

    WIPE_STATUS="SUCCESS"
    case "$PLAN" in
      fast-header-nuke)
        echo "==> [WARNING] Drive failed SMART health check ($HEALTH_BADGE)!"
        echo "==> Skipping full-disk write to avoid stalling on bad sectors."
        echo "==> Executing 2-second controller/header nuke (partition tables + first/last 10 MiB)..."
        if [[ "$DEV_NAME" == nvme* ]]; then
          timeout 15 nvme format "$DEV_PATH" --ses=2 --force 2>&1 || timeout 15 nvme format "$DEV_PATH" --ses=1 --force 2>&1 || true
        elif [ "$DEV_ROTA" = "0" ]; then
          timeout 15 blkdiscard -f "$DEV_PATH" 2>&1 || true
        fi
        timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=10 conv=notrunc status=none 2>&1 || true
        MIB_TOTAL="$(( DEV_BYTES / 1048576 ))"
        if [ "$MIB_TOTAL" -gt 20 ]; then
          timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=10 seek="$(( MIB_TOTAL - 10 ))" conv=notrunc status=none 2>&1 || true
        fi
        WIPE_STATUS="DESTROY-EWASTE"
        ;;
      nvme-crypto-erase)
        echo "==> Attempting NVMe Cryptographic Erase (--ses=2)..."
        if nvme format "$DEV_PATH" --ses=2 --force 2>&1; then
          echo "==> NVMe Cryptographic Erase succeeded."
        elif nvme format "$DEV_PATH" --ses=1 --force 2>&1; then
          echo "==> NVMe User Data Erase (--ses=1) succeeded."
        else
          echo "==> NVMe format unsupported; executing fast header/table scrub..."
          blkdiscard -f "$DEV_PATH" 2>&1 || true
          timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=32 conv=notrunc status=none 2>&1 || true
          MIB_TOTAL="$(( DEV_BYTES / 1048576 ))"
          if [ "$MIB_TOTAL" -gt 64 ]; then
            timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=32 seek="$(( MIB_TOTAL - 32 ))" conv=notrunc status=none 2>&1 || true
          fi
        fi
        ;;
      blkdiscard-trim)
        echo "==> Issuing SSD/Flash TRIM discard (blkdiscard -f)..."
        if blkdiscard -f "$DEV_PATH" 2>&1; then
          echo "==> SSD TRIM discard completed successfully."
        else
          echo "==> blkdiscard unsupported on USB bridge (typical for USB flash drives)."
          echo "==> Executing fast header/partition table wipe (first & last 32 MiB)..."
          timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=32 conv=notrunc status=none 2>&1 || true
          MIB_TOTAL="$(( DEV_BYTES / 1048576 ))"
          if [ "$MIB_TOTAL" -gt 64 ]; then
            timeout 15 dd if=/dev/zero of="$DEV_PATH" bs=1M count=32 seek="$(( MIB_TOTAL - 32 ))" conv=notrunc status=none 2>&1 || true
          fi
          echo "==> Fast header/table scrub completed (drive cleared for immediate reuse)."
        fi
        ;;
      shred-zero-fill)
        echo "==> Performing full zero-fill sanitization..."
        shred -v -n 0 -z "$DEV_PATH"
        ;;
      nwipe-dodshort)
        echo "==> Performing DoD 3-pass sanitization via nwipe..."
        if ! nwipe --autonuke --nogui --method=dodshort --verify=last "$DEV_PATH" 2>&1; then
          echo "==> nwipe failed; falling back to 3-pass shred..."
          shred -v -n 3 -z "$DEV_PATH"
        fi
        ;;
      *)
        echo "==> Performing 1-pass random + zero-fill sanitization..."
        shred -v -n 1 -z "$DEV_PATH"
        ;;
    esac || WIPE_STATUS="FAILED"

    echo "==> Scrubbing remaining filesystem/partition table signatures..."
    wipefs --all --force "$DEV_PATH" 2>&1 || true

    END_ISO="$(date -u --iso-8601=seconds)"
    echo "----------------------------------------------------------------------"
    echo "End (UTC)    : $END_ISO"
    echo "Status       : $WIPE_STATUS"
    echo "Certificate  : $CERT_LOG"
    echo "======================================================================"

    update_state "$WIPE_STATUS"

    # Append completion record to persistent Serial Number Registry (/var/log/wipestone/registry.tsv)
    END_EPOCH="$(date +%s)"
    REG_STATUS="$WIPE_STATUS"
    [ "$WIPE_STATUS" = "SUCCESS" ] && REG_STATUS="WIPE-PASS"
    [ "$WIPE_STATUS" = "FAILED" ] && REG_STATUS="WIPE-FAIL"
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
      "$SAFE_SERIAL" "$END_EPOCH" "$END_ISO" "$DEV_MODEL" "$DEV_SIZE" \
      "$REG_STATUS" "$PLAN" "$HEALTH_BADGE" "$CERT_LOG" >> "$REGISTRY_FILE"
    chmod 0644 "$REGISTRY_FILE" 2>/dev/null || true

    if [ "$WIPE_STATUS" = "SUCCESS" ]; then
      sound_signal success
    elif [ "$WIPE_STATUS" = "DESTROY-EWASTE" ]; then
      echo "==> [ACTION REQUIRED] Hardware is FAILING: headers nuked; sends to physical destruction / e-waste!"
      sound_signal error
    else
      sound_signal error
      exit 1
    fi
  '';

  # ----------------------------------------------------------------------------
  # Operator Control CLI: wipestone-ctl
  # ----------------------------------------------------------------------------
  wipestoneCtl = pkgs.writeShellScriptBin "wipestone-ctl" ''
    set -euo pipefail

    ARM_FILE="/run/wipestone-armed"
    LOG_DIR="${cfg.logDir}"
    DEFAULT_MINS="${toString cfg.defaultArmMinutes}"

    cmd="''${1:-status}"

    case "$cmd" in
      arm)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl arm [minutes]" >&2
          exit 1
        fi
        MINS="''${2:-$DEFAULT_MINS}"
        if ! [[ "$MINS" =~ ^[0-9]+$ ]] || [ "$MINS" -lt 1 ]; then
          echo "Minutes must be a positive integer (got: $MINS)" >&2
          exit 1
        fi
        NOW="$(date +%s)"
        EXPIRES="$((NOW + MINS * 60))"
        echo "$EXPIRES" > "$ARM_FILE"
        chmod 0644 "$ARM_FILE"
        echo "WARNING: wipestone ARMED for $MINS minute(s) (auto-disarms at $(date -d "@$EXPIRES" '+%H:%M:%S'))."
        echo "  Bus filter  : ${if cfg.restrictToBus == null then "ALL non-system disks" else cfg.restrictToBus}"
        echo "  Wipe method : ${cfg.wipeMethod}"
        echo "  Plug in target drive now, or run 'sudo wipestone-ctl disarm' to cancel."
        ;;
      disarm)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl disarm" >&2
          exit 1
        fi
        rm -f "$ARM_FILE"
        echo "wipestone DISARMED (hotplug drives ignored; active wipe jobs left running)."
        ;;
      stop)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl stop" >&2
          exit 1
        fi
        rm -f "$ARM_FILE"
        ${pkgs.systemd}/bin/systemctl stop 'wipestone-disk@*' 2>/dev/null || true
        ${pkgs.procps}/bin/pkill -x badblocks 2>/dev/null || true
        # Record any active WIPING jobs as STOPPED in state & registry history
        for sf in /run/wipestone-state/*.tsv; do
          [ -f "$sf" ] || continue
          IFS=$'\t' read -r s_dev s_sz s_szb s_mod s_sn s_pl s_pas s_ts s_ss s_st s_hl s_cert < "$sf"
          if [ "$s_st" = "WIPING" ]; then
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
              "$s_dev" "$s_sz" "$s_szb" "$s_mod" "$s_sn" "$s_pl" "$s_pas" "$s_ts" "$s_ss" "STOPPED" "$s_hl" "$s_cert" > "$sf"
            mkdir -p /var/log/wipestone
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
              "$(date -u --iso-8601=seconds)" "$(date +%s)" "$s_sn" "$s_mod" "$s_sz" "WIPE-STOPPED" "$s_pl" "$s_hl" "$s_cert" >> /var/log/wipestone/registry.tsv
          fi
        done
        echo "wipestone DISARMED and all active wipe jobs STOPPED."
        ;;
      stop-dev)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl stop-dev <dev>" >&2
          exit 1
        fi
        TARGET="''${2:-}"
        if [ -z "$TARGET" ]; then
          echo "Usage: sudo wipestone-ctl stop-dev <sdX|/dev/sdX>" >&2
          exit 1
        fi
        DEV_NODE="$(basename "$TARGET")"
        ${pkgs.systemd}/bin/systemctl stop "wipestone-disk@$DEV_NODE.service" 2>/dev/null || true
        ${pkgs.procps}/bin/pkill -f "badblocks.*/dev/$DEV_NODE" 2>/dev/null || true
        ${pkgs.procps}/bin/pkill -f "wipestone-ctl test /dev/$DEV_NODE" 2>/dev/null || true
        sf="/run/wipestone-state/$DEV_NODE.tsv"
        if [ -f "$sf" ]; then
          IFS=$'\t' read -r s_dev s_sz s_szb s_mod s_sn s_pl s_pas s_ts s_ss s_st s_hl s_cert < "$sf"
          if [ "$s_st" = "WIPING" ]; then
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
              "$s_dev" "$s_sz" "$s_szb" "$s_mod" "$s_sn" "$s_pl" "$s_pas" "$s_ts" "$s_ss" "STOPPED" "$s_hl" "$s_cert" > "$sf"
            mkdir -p /var/log/wipestone
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
              "$(date -u --iso-8601=seconds)" "$(date +%s)" "$s_sn" "$s_mod" "$s_sz" "WIPE-STOPPED" "$s_pl" "$s_hl" "$s_cert" >> /var/log/wipestone/registry.tsv
          fi
        fi
        echo "Stopped active jobs on /dev/$DEV_NODE."
        ;;
      set-mode)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl set-mode {quick-discard|zero|dod}" >&2
          exit 1
        fi
        NEW_MODE="''${2:-}"
        case "$NEW_MODE" in
          quick-discard|zero|dod)
            echo "$NEW_MODE" > /run/wipestone-mode
            chmod 0644 /run/wipestone-mode
            echo "Wipe mode updated to: $NEW_MODE"
            ;;
          *)
            echo "Invalid mode '$NEW_MODE'. Choose: quick-discard | zero | dod" >&2
            exit 1
            ;;
        esac
        ;;
      status)
        echo "=== Wipestone Appliance Status ==="
        if [ -f "$ARM_FILE" ]; then
          EXPIRES="$(cat "$ARM_FILE" 2>/dev/null || echo 0)"
          NOW="$(date +%s)"
          if [[ "$EXPIRES" =~ ^[0-9]+$ ]] && [ "$NOW" -le "$EXPIRES" ]; then
            REM="$(( (EXPIRES - NOW + 59) / 60 ))"
            echo "State         : ARMED (~$REM min remaining; expires $(date -d "@$EXPIRES" '+%H:%M:%S'))"
          else
            echo "State         : DISARMED (previous arm timer expired)"
          fi
        else
          echo "State         : DISARMED (safe)"
        fi
        echo "Bus filter    : ${if cfg.restrictToBus == null then "ALL non-system disks" else cfg.restrictToBus}"
        echo "Wipe method   : ${cfg.wipeMethod}"
        echo "Sound alerts  : ${if cfg.soundAlerts then "enabled" else "disabled"}"
        echo "Log directory : $LOG_DIR"
        echo ""
        echo "Attached whole disks:"
        ${pkgs.util-linux}/bin/lsblk -d -o NAME,SIZE,TRAN,ROTA,MODEL,SERIAL
        ;;
      dry-run)
        TARGET="''${2:-}"
        if [ -z "$TARGET" ]; then
          echo "Usage: wipestone-ctl dry-run /dev/sdX" >&2
          exit 1
        fi
        exec "${wipestoneWorker}/bin/wipestone-disk" --dry-run "$TARGET"
        ;;
      trigger)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl trigger <dev> [--force]" >&2
          exit 1
        fi
        TARGET="''${2:-}"
        if [ -z "$TARGET" ]; then
          echo "Usage: sudo wipestone-ctl trigger <sdX|/dev/sdX> [--force]" >&2
          exit 1
        fi
        DEV_NODE="$(basename "$TARGET")"
        touch "/run/wipestone-manual-$DEV_NODE"
        if [ "''${3:-}" = "--force" ]; then
          touch "/run/wipestone-force-$DEV_NODE"
        fi
        ${pkgs.systemd}/bin/systemctl reset-failed "wipestone-disk@$DEV_NODE.service" 2>/dev/null || true
        ${pkgs.systemd}/bin/systemctl restart --no-block "wipestone-disk@$DEV_NODE.service"
        ;;
      history)
        REG="$LOG_DIR/registry.tsv"
        if [ ! -f "$REG" ]; then
          echo "No drives recorded in $REG yet."
          exit 0
        fi
        printf "%-18s %-22s %-20s %-8s %-15s %s\n" "SERIAL" "COMPLETED (UTC)" "MODEL" "SIZE" "STATUS" "HEALTH"
        printf "%s\n" "--------------------------------------------------------------------------------------------------------"
        ${pkgs.gawk}/bin/awk -F'\t' '{ printf "%-18s %-22s %-20s %-8s %-15s %s\n", substr($1,1,17), $3, substr($4,1,19), $5, $6, $8 }' "$REG" | tail -n 25
        ;;
      purge)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl purge" >&2
          exit 1
        fi
        rm -f "$LOG_DIR"/wipe-*.log "$LOG_DIR"/test-*.log
        : > "$LOG_DIR/registry.tsv"
        echo "Purged all wipe/test logs and cleared $LOG_DIR/registry.tsv."
        ;;
      health)
        TARGET="''${2:-}"
        if [ -n "$TARGET" ]; then
          DEVS=("$TARGET")
        else
          mapfile -t DEVS < <(${pkgs.util-linux}/bin/lsblk -dpno NAME,TYPE | ${pkgs.gawk}/bin/awk '$2 == "disk" {print $1}')
        fi
        for d in "''${DEVS[@]}"; do
          [ -b "$d" ] || continue
          BYTES="$(${pkgs.util-linux}/bin/lsblk -bdno SIZE "$d" 2>/dev/null || echo 0)"
          [ "''${BYTES:-0}" -gt 0 ] || continue
          MODEL="$(${pkgs.util-linux}/bin/lsblk -dno MODEL "$d" 2>/dev/null | xargs || echo "Unknown")"
          SIZE="$(${pkgs.util-linux}/bin/lsblk -dno SIZE "$d" 2>/dev/null | xargs || echo "?")"
          echo "=== Health Report: $d ($MODEL - $SIZE) ==="
          SMART_OK=0
          for dflag in "" "-d sat" "-d sntjmicron" "-d sntrealtek" "-d sntasmedia"; do
            if OUT="$(${pkgs.smartmontools}/bin/smartctl -H -A $dflag "$d" 2>/dev/null)" && echo "$OUT" | grep -qE "(SMART overall-health|SMART Health Status)"; then
              echo "$OUT" | grep -E "(SMART overall-health|SMART Health Status|Reallocated_Sector|Current_Pending_Sector|Offline_Uncorrectable|Power_On_Hours|Temperature|Percentage Used|Available Spare|Media and Data Integrity)" || true
              SMART_OK=1
              break
            fi
          done
          if [ "$SMART_OK" -eq 0 ]; then
            echo "  SMART: Not supported over this USB flash controller (or run with sudo for full bridge probe)"
          fi
        done
        ;;
      test)
        if [ "$(id -u)" -ne 0 ]; then
          echo "Run with sudo: sudo wipestone-ctl test <dev> [--destructive]" >&2
          exit 1
        fi
        TARGET="''${2:-}"
        DESTRUCTIVE="''${3:-}"
        if [ -z "$TARGET" ] || [ ! -b "$TARGET" ]; then
          echo "Usage: wipestone-ctl test <block-device> [--destructive]" >&2
          exit 1
        fi
        mkdir -p "$LOG_DIR"
        TS_FILE="$(date -u +%Y%m%dT%H%M%SZ)"
        DEV_NODE="$(basename "$TARGET")"
        T_MODEL="$(${pkgs.util-linux}/bin/lsblk -dno MODEL "$TARGET" 2>/dev/null | xargs || echo "USB Drive")"
        T_SIZE="$(${pkgs.util-linux}/bin/lsblk -dno SIZE "$TARGET" 2>/dev/null | xargs || echo "?")"
        T_SERIAL="$(${pkgs.util-linux}/bin/lsblk -dno SERIAL "$TARGET" 2>/dev/null | tr -cd 'A-Za-z0-9._-' || echo "noserial")"
        [ -z "$T_SERIAL" ] && T_SERIAL="noserial"
        TEST_LOG="$LOG_DIR/test-''${TS_FILE}-''${T_SERIAL}-''${DEV_NODE}.log"
        set +e
        if [ "$DESTRUCTIVE" = "--destructive" ]; then
          echo "Running DESTRUCTIVE write/read surface test on $TARGET..." | tee "$TEST_LOG"
          ${pkgs.coreutils}/bin/stdbuf -o0 -e0 ${pkgs.e2fsprogs}/bin/badblocks -wsv "$TARGET" 2>&1 | tee -a "$TEST_LOG"
          RC=''${PIPESTATUS[0]}
        else
          echo "Running non-destructive read surface test on $TARGET..." | tee "$TEST_LOG"
          ${pkgs.coreutils}/bin/stdbuf -o0 -e0 ${pkgs.e2fsprogs}/bin/badblocks -sv "$TARGET" 2>&1 | tee -a "$TEST_LOG"
          RC=''${PIPESTATUS[0]}
        fi
        set -e
        T_STATUS="TEST-PASS"
        if [ "$RC" -eq 143 ] || [ "$RC" -eq 15 ]; then
          T_STATUS="TEST-STOPPED"
        elif [ "$RC" -ne 0 ]; then
          T_STATUS="TEST-FAIL"
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$(date -u --iso-8601=seconds)" "$(date +%s)" "$T_SERIAL" "$T_MODEL" "$T_SIZE" "$T_STATUS" "badblocks-sv" "Surface Scan" "$TEST_LOG" >> "$LOG_DIR/registry.tsv"
        exit "$RC"
        ;;
      logs|watch)
        if [ "''${2:-}" = "--raw" ]; then
          exec ${pkgs.systemd}/bin/journalctl -u 'wipestone-disk@*' -f
        fi
        exec ${pkgs.python3}/bin/python3 - "$ARM_FILE" "$LOG_DIR" "${if cfg.restrictToBus == null then "ALL" else cfg.restrictToBus}" "${cfg.wipeMethod}" <<'PY'
import glob, os, shutil, sys, time

arm_file, log_dir, bus_filter, wipe_method = sys.argv[1:5]
state_dir = "/run/wipestone-state"

# Catppuccin Mocha ANSI palette
RST   = "\033[0m"
BOLD  = "\033[1m"
DIM   = "\033[2m"
MAUVE = "\033[38;2;203;166;247m"
BLUE  = "\033[38;2;137;180;250m"
GREEN = "\033[38;2;166;227;161m"
PEACH = "\033[38;2;250;179;135m"
RED   = "\033[38;2;243;139;168m"
TEXT  = "\033[38;2;205;214;244m"
SUB   = "\033[38;2;166;173;200m"
SURF  = "\033[38;2;88;91;112m"

prev_sectors = {}
prev_time = {}

def read_sectors(dev):
    try:
        with open(f"/sys/class/block/{dev}/stat") as f:
            return int(f.read().split()[6])
    except Exception:
        return 0

def fmt_eta(secs):
    if secs <= 0 or secs > 86400 * 7:
        return "--:--"
    m, s = divmod(int(secs), 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"

def draw_bar(pct, width=28, color=BLUE):
    pct = max(0.0, min(100.0, pct))
    filled = int(round((pct / 100.0) * width))
    return f"{color}{'█' * filled}{SURF}{'░' * (width - filled)}{RST}"

print("\033[?25l", end="", flush=True)
try:
    while True:
        cols = max(88, min(120, shutil.get_terminal_size((100, 30)).columns))
        now = time.time()
        out = ["\033[H\033[2J"]

        # Header Box (btop style)
        out.append(f"{MAUVE}╭{'─' * (cols - 2)}╮{RST}")
        title = f" {BOLD}{MAUVE}⚡ WIPESTONE SANITIZATION TELEMETRY{RST}  {SUB}(bus: {bus_filter} | mode: {wipe_method} | Ctrl+C exit){RST}"
        out.append(f"{MAUVE}│{RST}{title}")

        # Armed status bar
        armed_str = f"{GREEN}● DISARMED (SAFE){RST}"
        if os.path.isfile(arm_file):
            try:
                exp = int(open(arm_file).read().strip())
                if now <= exp:
                    rem = int(exp - now)
                    armed_str = f"{PEACH}{BOLD}● ARMED{RST} {PEACH}(auto-disarms in {fmt_eta(rem)}){RST}"
            except Exception:
                pass
        out.append(f"{MAUVE}│{RST}  State: {armed_str}")
        out.append(f"{MAUVE}├{'─' * (cols - 2)}┤{RST}")

        files = sorted(glob.glob(f"{state_dir}/*.tsv"))
        active_files = []
        unplugged_history = []
        for sf in files:
            dev_node = os.path.basename(sf)[:-4]
            try:
                cur_sz = int(open(f"/sys/class/block/{dev_node}/size").read().strip())
            except Exception:
                cur_sz = 0
            if cur_sz > 0:
                active_files.append(sf)
            else:
                unplugged_history.append(sf)

        out.append(f"{MAUVE}│{RST} {BOLD}{SUB}Connected Drive Bays ({len(active_files)} attached):{RST}")
        if not active_files:
            out.append(f"{MAUVE}│{RST}   {SUB}No target drives currently plugged into active bays.{RST}")
            out.append(f"{MAUVE}│{RST}   {DIM}Run 'sudo wipestone-ctl arm 30' and hotplug a target USB drive to begin.{RST}")
        else:
            for sf in active_files:
                try:
                    parts = open(sf).read().rstrip("\n").split("\t")
                    if len(parts) >= 12:
                        dev, size_h, size_b, model, serial, plan, passes, t_start, s_start, state, health, cert = parts[:12]
                    else:
                        dev, size_h, size_b, model, serial, plan, passes, t_start, s_start, state, cert = parts[:11]
                        health = "UNKNOWN"
                    size_b, passes, t_start, s_start = int(size_b), int(passes), int(t_start), int(s_start)
                except Exception:
                    continue

                cur_s = read_sectors(dev)
                dt = max(0.2, now - prev_time.get(dev, now - 1.0))
                ds = max(0, cur_s - prev_sectors.get(dev, cur_s))
                prev_sectors[dev] = cur_s
                prev_time[dev] = now

                mb_s = (ds * 512.0) / (1024.0 * 1024.0) / dt if state == "WIPING" else 0.0
                written_b = max(0, (cur_s - s_start) * 512)
                total_target_b = max(1, size_b * passes)

                if state == "SUCCESS":
                    pct = 100.0
                    badge = f"{GREEN}{BOLD}✔ COMPLETE{RST}"
                    bar = draw_bar(100.0, 26, GREEN)
                    eta_str = "00:00"
                elif state == "ALREADY-WIPED":
                    pct = 100.0
                    badge = f"{GREEN}{BOLD}✔ RECENT  {RST}"
                    bar = draw_bar(100.0, 26, GREEN)
                    eta_str = "SKIPPED"
                elif state in ("DESTROY-EWASTE", "KNOWN-EWASTE"):
                    pct = 100.0
                    badge = f"{RED}{BOLD}⚠ E-WASTE {RST}"
                    bar = draw_bar(100.0, 26, RED)
                    eta_str = "DESTROY"
                elif state == "FAILED":
                    pct = min(99.0, (written_b / total_target_b) * 100.0)
                    badge = f"{RED}{BOLD}✖ FAILED  {RST}"
                    bar = draw_bar(pct, 26, RED)
                    eta_str = "--:--"
                else:
                    pct = min(99.9, (written_b / total_target_b) * 100.0)
                    badge = f"{PEACH}{BOLD}⟳ WIPING  {RST}"
                    bar = draw_bar(pct, 26, BLUE)
                    rem_b = max(0, total_target_b - written_b)
                    eta_str = fmt_eta(rem_b / (mb_s * 1024 * 1024)) if mb_s > 0.1 else "calc..."

                if health.startswith("FAILING") or state in ("DESTROY-EWASTE", "KNOWN-EWASTE"):
                    h_str = f"{RED}{BOLD}⚠ {health}{RST}"
                elif health.startswith("HEALTHY"):
                    h_str = f"{GREEN}♥ {health}{RST}"
                else:
                    h_str = f"{BLUE}♥ {health}{RST}"

                elapsed = fmt_eta(now - t_start) if state == "WIPING" else "--:--"
                out.append(f"{MAUVE}│{RST} {BOLD}{TEXT}/dev/{dev:<6}{RST} {SUB}{size_h:>6}  {model[:18]:<18}  SN:{serial[:14]:<14}{RST}  {h_str}")
                out.append(f"{MAUVE}│{RST}   {badge} {bar} {BOLD}{TEXT}{pct:5.1f}%{RST}  {BLUE}{mb_s:6.1f} MB/s{RST}  {SUB}ETA:{eta_str} (Elapsed:{elapsed}) [{plan}]{RST}")
                out.append(f"{MAUVE}│{RST}")

        out.append(f"{MAUVE}├{'─' * (cols - 2)}┤{RST}")
        reg_file = os.path.join(log_dir, "registry.tsv")
        reg_lines = []
        if os.path.isfile(reg_file):
            try:
                reg_lines = [l.rstrip("\n").split("\t") for l in open(reg_file) if l.strip()]
            except Exception:
                pass
        out.append(f"{MAUVE}│{RST} {BOLD}{SUB}Recent Wipe Registry ({len(reg_lines)} total recorded in {reg_file}):{RST}")
        if not reg_lines:
            out.append(f"{MAUVE}│{RST}   {DIM}(no drives recorded in registry yet){RST}")
        else:
            for r in reversed(reg_lines[-6:]):
                if len(r) >= 8:
                    r_sn, r_ep, r_iso, r_mod, r_sz, r_st, r_pl, r_hl = r[:8]
                    try:
                        age_m = max(0, int((now - int(r_ep)) // 60))
                        age_s = f"{age_m}m ago" if age_m < 60 else (f"{age_m // 60}h {age_m % 60}m ago" if age_m < 1440 else f"{age_m // 1440}d ago")
                    except Exception:
                        age_s = r_iso
                    st_col = GREEN if r_st == "SUCCESS" else RED
                    out.append(f"{MAUVE}│{RST}   {st_col}•{RST} {BOLD}{TEXT}SN:{r_sn[:15]:<15}{RST} {SUB}{r_sz:>6}  {r_mod[:18]:<18}  {st_col}{r_st:<14}{RST} {SUB}({age_s})  {r_hl[:26]}{RST}")
        out.append(f"{MAUVE}╰{'─' * (cols - 2)}╯{RST}")

        sys.stdout.write("\n".join(out) + "\n")
        sys.stdout.flush()
        time.sleep(1.0)
except KeyboardInterrupt:
    pass
finally:
    print("\033[?25h", end="", flush=True)
PY
        ;;
      gui)
        exec wipestone-gui
        ;;
      *)
        echo "Usage: wipestone-ctl {gui|arm [minutes]|disarm|set-mode <mode>|status|health [dev]|test <dev> [--destructive]|history|trigger <dev> [--force]|dry-run <dev>|logs [--raw]|watch}"
        exit 1
        ;;
    esac
  '';

  # ----------------------------------------------------------------------------
  # Native GTK4 / Libadwaita GUI Application: wipestone-gui
  # ----------------------------------------------------------------------------
  pyGuiEnv = pkgs.python3.withPackages (ps: [ ps.pygobject3 ]);

  wipestoneGuiScript = pkgs.writeText "wipestone-gui.py" ''
    import glob, json, os, subprocess, sys, time
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Gtk, Adw, GLib, Pango

    ARM_FILE = "/run/wipestone-armed"
    MODE_FILE = "/run/wipestone-mode"
    STATE_DIR = "/run/wipestone-state"
    LOG_DIR = "${cfg.logDir}"
    REG_FILE = os.path.join(LOG_DIR, "registry.tsv")
    DEFAULT_BUS = "${if cfg.restrictToBus == null then "ALL" else cfg.restrictToBus}"
    DEFAULT_MODE = "${cfg.wipeMethod}"
    DEFAULT_MINS = ${toString cfg.defaultArmMinutes}
    CTL_BIN = "${wipestoneCtl}/bin/wipestone-ctl"
    LSBLK_BIN = "${pkgs.util-linux}/bin/lsblk"
    FINDMNT_BIN = "${pkgs.util-linux}/bin/findmnt"

    CSS = """
    .armed-banner {
      background: alpha(@warning_bg_color, 0.25);
      border: 1px solid @warning_color;
      border-radius: 12px;
      padding: 12px 16px;
    }
    .disarmed-banner {
      background: alpha(@success_bg_color, 0.18);
      border: 1px solid alpha(@success_color, 0.5);
      border-radius: 12px;
      padding: 12px 16px;
    }
    .drive-card {
      background: @card_bg_color;
      border: 1px solid alpha(@borders, 0.6);
      border-radius: 12px;
      padding: 14px 16px;
    }
    .drive-card-ewaste {
      background: alpha(@error_bg_color, 0.18);
      border: 1px solid @error_color;
      border-radius: 12px;
      padding: 14px 16px;
    }
    .pill-healthy {
      background: alpha(@success_bg_color, 0.28);
      color: @success_color;
      border-radius: 999px;
      padding: 3px 10px;
      font-weight: bold;
      font-size: 0.85em;
    }
    .pill-warning {
      background: alpha(@warning_bg_color, 0.28);
      color: @warning_color;
      border-radius: 999px;
      padding: 3px 10px;
      font-weight: bold;
      font-size: 0.85em;
    }
    .pill-danger {
      background: alpha(@error_bg_color, 0.32);
      color: @error_color;
      border-radius: 999px;
      padding: 3px 10px;
      font-weight: bold;
      font-size: 0.85em;
    }
    .pill-info {
      background: alpha(@accent_bg_color, 0.25);
      color: @accent_color;
      border-radius: 999px;
      padding: 3px 10px;
      font-weight: bold;
      font-size: 0.85em;
    }
    .mono-stat {
      font-family: monospace;
      font-size: 0.92em;
    }
    """

    def fmt_eta(secs):
        if secs <= 0 or secs > 86400 * 7:
            return "--:--"
        m, s = divmod(int(secs), 60)
        h, m = divmod(m, 60)
        return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"

    def read_sectors(dev):
        try:
            with open(f"/sys/class/block/{dev}/stat") as f:
                return int(f.read().split()[6])
        except Exception:
            return 0

    def get_protected_disks():
        protected = set()
        for mnt in ["/", "/boot", "/boot/efi", "/nix", "/nix/store", "/var"]:
            try:
                src = subprocess.check_output([FINDMNT_BIN, "-n", "-o", "SOURCE", mnt], stderr=subprocess.DEVNULL, text=True).strip()
                if not src:
                    continue
                src = src.split("[")[0]
                out = subprocess.check_output([LSBLK_BIN, "-s", "-nr", "-o", "NAME,TYPE", src], stderr=subprocess.DEVNULL, text=True)
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == "disk":
                        protected.add(parts[0])
            except Exception:
                pass
        return protected

    class WipestoneWindow(Adw.ApplicationWindow):
        def __init__(self, app):
            super().__init__(application=app, title="Wipestone Sanitizer", default_width=920, default_height=720)
            self.prev_sectors = {}
            self.prev_time = {}
            self.prev_active_wipes = set()
            self.testing_devs = set()
            self.test_progress = {}
            self.stop_requested = False
            self.drive_widgets = {}
            self.drives_sig = None
            self.protected_disks = get_protected_disks()

            # Load CSS
            provider = Gtk.CssProvider()
            provider.load_from_data(CSS.encode("utf-8"))
            Gtk.StyleContext.add_provider_for_display(self.get_display(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

            self.toast_overlay = Adw.ToastOverlay()
            self.set_content(self.toast_overlay)

            toolbar_view = Adw.ToolbarView()
            self.toast_overlay.set_child(toolbar_view)

            # Header Bar
            header = Adw.HeaderBar()
            title_widget = Adw.WindowTitle(title="Wipestone Sanitization Appliance", subtitle=f"Bus Filter: {DEFAULT_BUS}  •  OS Guard Active ({', '.join(sorted(self.protected_disks)) or 'protected'})")
            header.set_title_widget(title_widget)

            # Mode dropdown in header
            self.modes = ["quick-discard", "zero", "dod"]
            mode_labels = ["Mode: Quick (Crypto/TRIM)", "Mode: Full Zero-Fill", "Mode: DoD 3-Pass"]
            self.mode_drop = Gtk.DropDown.new_from_strings(mode_labels)
            cur_m = self.get_current_mode()
            if cur_m in self.modes:
                self.mode_drop.set_selected(self.modes.index(cur_m))
            self.mode_drop.connect("notify::selected", self.on_mode_changed)
            header.pack_end(self.mode_drop)

            toolbar_view.add_top_bar(header)

            # Main Scrolled Content
            scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
            toolbar_view.set_content(scroll)

            clamp = Adw.Clamp(maximum_size=900, tightening_threshold=700)
            scroll.set_child(clamp)

            main_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18, margin_top=18, margin_bottom=24, margin_start=18, margin_end=18)
            clamp.set_child(main_box)

            # 1. Armed / Control Banner Card
            self.banner_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
            self.banner_box.add_css_class("disarmed-banner")
            main_box.append(self.banner_box)

            status_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True, valign=Gtk.Align.CENTER)
            self.state_title = Gtk.Label(xalign=0)
            self.state_title.set_markup("<b>● DISARMED (SAFE MODE)</b>")
            self.state_sub = Gtk.Label(xalign=0, label="Hotplugging drives is safe. Click Arm below or trigger an individual drive to begin sanitization.")
            self.state_sub.add_css_class("dim-label")
            status_col.append(self.state_title)
            status_col.append(self.state_sub)
            self.banner_box.append(status_col)

            btn_col = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, valign=Gtk.Align.CENTER)
            self.arm_mins_list = [5, 15, 30, 60]
            self.arm_drop = Gtk.DropDown.new_from_strings(["5m", "15m", "30m", "60m", "Custom..."])
            self.arm_drop.set_selected(2)  # default 30m
            self.arm_spin = Gtk.SpinButton.new_with_range(1, 480, 5)
            self.arm_spin.set_value(30)
            self.arm_spin.set_visible(False)
            self.arm_drop.connect("notify::selected", lambda d, _p: self.arm_spin.set_visible(d.get_selected() == 4))

            self.btn_arm = Gtk.Button(label="Arm")
            self.btn_arm.add_css_class("suggested-action")
            self.btn_arm.connect("clicked", lambda *_: self.run_privileged(["arm", str(int(self.arm_spin.get_value()) if self.arm_drop.get_selected() == 4 else self.arm_mins_list[self.arm_drop.get_selected()])]))

            self.btn_disarm = Gtk.Button(label="Disarm")
            self.btn_disarm.connect("clicked", lambda *_: self.run_privileged(["disarm"], success_toast="Disarmed — hotplugging drives is now safe"))
            self.btn_disarm.set_visible(False)

            self.btn_stop = Gtk.Button(label="STOP All")
            self.btn_stop.add_css_class("destructive-action")
            self.btn_stop.connect("clicked", lambda *_: (setattr(self, "stop_requested", True), self.run_privileged(["stop"], success_toast="Disarmed and all active wipe jobs stopped")))
            self.btn_stop.set_sensitive(False)

            btn_col.append(self.arm_drop)
            btn_col.append(self.arm_spin)
            btn_col.append(self.btn_arm)
            btn_col.append(self.btn_disarm)
            btn_col.append(self.btn_stop)
            self.banner_box.append(btn_col)

            # 2. Connected Drive Bays Section
            bays_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.bays_title = Gtk.Label(xalign=0)
            self.bays_title.set_markup("<b>Connected Target Drive Bays</b>")
            self.bays_title.add_css_class("heading")
            bays_hdr.append(self.bays_title)
            main_box.append(bays_hdr)

            self.drives_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            main_box.append(self.drives_box)

            # 3. Persistent Serial Number Registry Section
            reg_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8, margin_top=8)
            self.reg_title = Gtk.Label(xalign=0, hexpand=True)
            self.reg_title.set_markup("<b>Recent Wipe Registry (Serial Number Memory)</b>")
            self.reg_title.add_css_class("heading")
            reg_hdr.append(self.reg_title)
            btn_purge = Gtk.Button(label="Clear Logs")
            btn_purge.connect("clicked", lambda *_: self.run_privileged(["purge"], success_toast="Cleared wipe and test logs"))
            reg_hdr.append(btn_purge)
            main_box.append(reg_hdr)

            self.reg_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
            self.reg_list.add_css_class("boxed-list")
            main_box.append(self.reg_list)

            self.refresh_ui()
            GLib.timeout_add(1000, self.refresh_ui)

        def get_current_mode(self):
            if os.path.isfile(MODE_FILE):
                try:
                    m = open(MODE_FILE).read().strip()
                    if m in ["quick-discard", "zero", "dod"]:
                        return m
                except Exception:
                    pass
            return DEFAULT_MODE

        def on_mode_changed(self, drop, _pspec):
            idx = drop.get_selected()
            if 0 <= idx < len(self.modes):
                new_m = self.modes[idx]
                if new_m != self.get_current_mode():
                    self.run_privileged(["set-mode", new_m])

        def show_toast(self, msg, timeout=4):
            self.toast_overlay.add_toast(Adw.Toast(title=msg, timeout=timeout))

        def _build_ctl_cmd(self, args):
            cmd = [CTL_BIN] + args
            if os.geteuid() != 0:
                pkexec_bin = "/run/wrappers/bin/pkexec" if os.path.exists("/run/wrappers/bin/pkexec") else "pkexec"
                cmd = [pkexec_bin, CTL_BIN] + args
            return cmd

        def run_privileged(self, args, success_toast=None):
            cmd = self._build_ctl_cmd(args)
            try:
                proc = subprocess.Popen(cmd)
                if success_toast:
                    import threading
                    def _wait():
                        rc = proc.wait()
                        if rc == 0:
                            GLib.idle_add(self.show_toast, success_toast)
                            GLib.timeout_add(300, self.refresh_ui)
                    threading.Thread(target=_wait, daemon=True).start()
            except Exception as e:
                self.show_text_dialog("Command Error", str(e))

        def show_text_dialog(self, title, body_text):
            from gi.repository import Gdk
            win = Adw.Window(title=title, transient_for=self, modal=True, default_width=760, default_height=520)
            key_ctrl = Gtk.EventControllerKey()
            key_ctrl.connect("key-pressed", lambda _c, keyval, _keycode, _state: (win.close(), True)[1] if keyval == Gdk.KEY_Escape else False)
            win.add_controller(key_ctrl)
            tv = Adw.ToolbarView()
            win.set_content(tv)
            hb = Adw.HeaderBar()
            tv.add_top_bar(hb)
            sw = Gtk.ScrolledWindow(vexpand=True, hexpand=True, margin_top=12, margin_bottom=12, margin_start=12, margin_end=12)
            tv.set_content(sw)
            text_view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            text_view.set_left_margin(12)
            text_view.set_right_margin(12)
            text_view.set_top_margin(12)
            text_view.set_bottom_margin(12)
            text_view.get_buffer().set_text(body_text)
            sw.set_child(text_view)
            win.present()

        def on_inspect_smart(self, dev_name):
            cmd = self._build_ctl_cmd(["health", f"/dev/{dev_name}"])
            try:
                out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)
            except subprocess.CalledProcessError as e:
                out = e.output or str(e)
            except Exception as e:
                out = str(e)
            self.show_text_dialog(f"SMART Health Report — /dev/{dev_name}", out)

        def on_test_drive(self, dev_name):
            import threading, re
            self.testing_devs.add(dev_name)
            self.test_progress[dev_name] = 0.0
            self.stop_requested = False
            self.refresh_ui()
            self.show_toast(f"Running surface test on /dev/{dev_name}...")
            cmd = self._build_ctl_cmd(["test", f"/dev/{dev_name}"])
            def _run():
                stopped = False
                lines = []
                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                    buf = ""
                    while True:
                        ch = proc.stdout.read(1)
                        if not ch:
                            break
                        if ch in ("\r", "\n"):
                            if buf.strip():
                                lines.append(buf)
                            buf = ""
                        else:
                            buf += ch
                            if ch == "%":
                                matches = re.findall(r"(\d+(?:\.\d+)?)%", buf)
                                if matches:
                                    self.test_progress[dev_name] = min(1.0, max(0.0, float(matches[-1]) / 100.0))
                                buf = ""
                    rc = proc.wait()
                    if rc in (-15, 15, 143) or self.stop_requested:
                        stopped = True
                    out = "\n".join(lines[-80:]) if lines else f"Exited with code {rc}"
                except Exception as e:
                    out = str(e)
                def _done():
                    self.testing_devs.discard(dev_name)
                    self.test_progress.pop(dev_name, None)
                    self.refresh_ui()
                    if stopped:
                        self.show_toast(f"Surface test on /dev/{dev_name} stopped")
                    else:
                        self.show_toast(f"Surface test on /dev/{dev_name} finished — see Registry")
                GLib.idle_add(_done)
            threading.Thread(target=_run, daemon=True).start()

        def get_connected_eligible_disks(self):
            disks = {}
            try:
                out = subprocess.check_output([LSBLK_BIN, "-J", "-b", "-d", "-o", "NAME,SIZE,TYPE,TRAN,ROTA,MODEL,SERIAL"], stderr=subprocess.DEVNULL, text=True)
                data = json.loads(out)
                for d in data.get("blockdevices", []):
                    name = d.get("name", "")
                    if d.get("type") != "disk":
                        continue
                    if name.startswith(("loop", "zram", "ram", "dm-", "sr", "fd", "nbd", "mtd")):
                        continue
                    size_b = int(d.get("size") or 0)
                    if size_b <= 0:
                        continue
                    if name in self.protected_disks:
                        continue
                    tran = (d.get("tran") or "").lower()
                    if DEFAULT_BUS != "ALL" and tran != DEFAULT_BUS:
                        continue
                    disks[name] = {
                        "dev": name,
                        "size_b": size_b,
                        "size_h": f"{size_b / (1024**3):.1f}G" if size_b >= 1024**3 else f"{size_b / (1024**2):.0f}M",
                        "model": (d.get("model") or "USB Disk").strip(),
                        "serial": (d.get("serial") or "noserial").strip(),
                        "tran": tran or "usb",
                    }
            except Exception:
                pass
            return disks

        def refresh_ui(self):
            now = time.time()

            # 1. Update Armed Banner
            is_armed = False
            rem_secs = 0
            if os.path.isfile(ARM_FILE):
                try:
                    exp = int(open(ARM_FILE).read().strip())
                    if now <= exp:
                        is_armed = True
                        rem_secs = int(exp - now)
                except Exception:
                    pass

            if is_armed:
                self.banner_box.remove_css_class("disarmed-banner")
                self.banner_box.add_css_class("armed-banner")
                self.state_title.set_markup(f"<b>⚡ ARMED — Hotplug Wipestone Active ({fmt_eta(rem_secs)} remaining)</b>")
                self.state_sub.set_text(f"Any {DEFAULT_BUS.upper()} drive plugged in will be automatically health-checked and sanitized ({self.get_current_mode()}).")
                self.btn_disarm.set_visible(True)
            else:
                self.banner_box.remove_css_class("armed-banner")
                self.banner_box.add_css_class("disarmed-banner")
                self.state_title.set_markup("<b>● DISARMED (SAFE MODE)</b>")
                self.state_sub.set_text("Hotplugging drives is safe. Click Arm or click Wipe on any connected drive below.")
                self.btn_disarm.set_visible(False)

            # 2. Load connected eligible drives & match state files strictly to physically present drives
            live_disks = self.get_connected_eligible_disks()
            state_map = {}
            for sf in sorted(glob.glob(f"{STATE_DIR}/*.tsv")):
                dev_node = os.path.basename(sf)[:-4]
                if dev_node not in live_disks:
                    continue
                try:
                    parts = open(sf).read().rstrip("\n").split("\t")
                    if len(parts) >= 12:
                        dev, size_h, size_b, model, serial, plan, passes, t_start, s_start, state, health, cert = parts[:12]
                        live_sn = "".join(c for c in live_disks[dev_node].get("serial", "") if c.isalnum() or c in "._-") or "noserial"
                        if live_sn != "noserial" and serial != "noserial" and live_sn != serial:
                            continue
                        state_map[dev] = {
                            "dev": dev, "size_h": size_h, "size_b": int(size_b), "model": model,
                            "serial": serial, "plan": plan, "passes": int(passes), "t_start": int(t_start),
                            "s_start": int(s_start), "state": state, "health": health, "cert": cert
                        }
                except Exception:
                    pass

            current_wiping = {d for d, info in state_map.items() if info.get("state") == "WIPING"}
            for finished_dev in (self.prev_active_wipes - current_wiping):
                f_info = state_map.get(finished_dev, {})
                f_state = f_info.get("state", "COMPLETED")
                f_model = f_info.get("model", finished_dev)
                if f_state in ("SUCCESS", "FAILED", "STOPPED", "COMPLETED"):
                    from gi.repository import Gio
                    notif = Gio.Notification.new(f"Wipestone {f_state}: /dev/{finished_dev}")
                    notif.set_body(f"{f_model} sanitization finished ({f_state}).")
                    app = self.get_application()
                    if app:
                        app.send_notification(f"wipe-{finished_dev}", notif)
            self.prev_active_wipes = current_wiping

            all_devs = sorted(live_disks.keys())

            # Load registry lookup by serial for idle plugged-in drives
            reg_by_serial = {}
            reg_rows = []
            if os.path.isfile(REG_FILE):
                try:
                    for line in open(REG_FILE):
                        if line.strip():
                            p = line.rstrip("\n").split("\t")
                            if len(p) >= 8:
                                reg_rows.append(p)
                                reg_by_serial[p[0]] = p
                except Exception:
                    pass

            self.bays_title.set_markup(f"<b>Connected Target Drive Bays ({len(all_devs)} attached)</b>")

            new_sig = [(d, state_map.get(d, {}).get("state", "READY"), state_map.get(d, {}).get("cert", ""), d in self.testing_devs) for d in all_devs]
            any_wiping = any(s[1] == "WIPING" for s in new_sig)
            self.btn_stop.set_sensitive(any_wiping or bool(self.testing_devs))
            skip_rebuild = bool(all_devs and not any_wiping and not self.testing_devs and new_sig == self.drives_sig)
            if not skip_rebuild:
                self.drives_sig = new_sig
                # Clear & rebuild drive cards
                child = self.drives_box.get_first_child()
                while child is not None:
                    nxt = child.get_next_sibling()
                    self.drives_box.remove(child)
                    child = nxt

            if skip_rebuild:
                pass
            elif not all_devs:
                empty_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                empty_card.add_css_class("drive-card")
                lbl1 = Gtk.Label(xalign=0)
                lbl1.set_markup("<b>No eligible target USB drives currently plugged in.</b>")
                lbl2 = Gtk.Label(xalign=0, label="Plug a target drive into your USB dock/hub. Your internal OS drive is strictly hardware-locked and hidden from wiping.")
                lbl2.add_css_class("dim-label")
                empty_card.append(lbl1)
                empty_card.append(lbl2)
                self.drives_box.append(empty_card)
            else:
                for dev in all_devs:
                    info = state_map.get(dev)
                    hw = live_disks.get(dev, {})
                    size_h = info["size_h"] if info else hw.get("size_h", "?")
                    size_b = info["size_b"] if info else hw.get("size_b", 1)
                    model = info["model"] if info else hw.get("model", "USB Drive")
                    serial = info["serial"] if info else hw.get("serial", "noserial")
                    state = info["state"] if info else "READY"
                    plan = info["plan"] if info else self.get_current_mode()
                    health = info["health"] if info else "Pending SMART probe"
                    cert = info["cert"] if info else ""

                    # Check if an idle READY drive is already in the registry
                    safe_sn = "".join(c for c in serial if c.isalnum() or c in "._-")
                    if state == "READY" and safe_sn in reg_by_serial:
                        r_entry = reg_by_serial[safe_sn]
                        r_st = r_entry[5]
                        health = r_entry[7]
                        cert = r_entry[8] if len(r_entry) > 8 else ""
                        try:
                            age_m = max(0, int((now - int(r_entry[1])) // 60))
                            age_s = f"{age_m}m ago" if age_m < 60 else f"{age_m // 60}h ago"
                        except Exception:
                            age_s = "recently"
                        if r_st == "DESTROY-EWASTE":
                            state = "KNOWN-EWASTE"
                            plan = f"known-ewaste ({age_s})"
                        elif r_st in ("SUCCESS", "WIPE-PASS"):
                            state = "ALREADY-WIPED"
                            plan = f"already-wiped ({age_s})"

                    # Compute live progress & speed
                    cur_s = read_sectors(dev)
                    dt = max(0.2, now - self.prev_time.get(dev, now - 1.0))
                    ds = max(0, cur_s - self.prev_sectors.get(dev, cur_s))
                    self.prev_sectors[dev] = cur_s
                    self.prev_time[dev] = now

                    if state == "WIPING" and info:
                        written_b = max(0, (cur_s - info["s_start"]) * 512)
                        total_b = max(1, size_b * info["passes"])
                        pct = min(0.999, max(0.0, written_b / total_b))
                        rem_b = max(0, total_b - written_b)
                        elapsed_s = max(1.0, now - info["t_start"])
                        avg_bps = written_b / elapsed_s
                        mb_s = avg_bps / (1024.0 * 1024.0)
                        eta_s = fmt_eta(rem_b / avg_bps) if (elapsed_s >= 3.0 and avg_bps > 102400) else "calculating..."
                        el_s = fmt_eta(elapsed_s)
                        stat_line = f"WIPING ({pct*100:5.1f}%)  •  {mb_s:6.1f} MB/s  •  ETA: {eta_s}  •  Elapsed: {el_s}  •  Plan: {plan}"
                    elif state == "SUCCESS":
                        pct = 1.0
                        stat_line = f"✔ SANITIZATION COMPLETE (100%)  •  Plan: {plan}"
                    elif state == "ALREADY-WIPED":
                        pct = 1.0
                        stat_line = f"✔ ALREADY WIPED RECENTLY (Skipped duplicate wipe)  •  {plan}"
                    elif state in ("DESTROY-EWASTE", "KNOWN-EWASTE"):
                        pct = 1.0
                        stat_line = f"⚠ HARDWARE FAILING / HEADERS NUKED — SEND TO PHYSICAL E-WASTE DESTRUCTION  •  {plan}"
                    elif state == "FAILED":
                        pct = 0.0
                        stat_line = f"✖ SANITIZATION FAILED — Check SMART health or logs"
                    else:
                        pct = 0.0
                        stat_line = f"Ready to sanitize  •  Selected mode: {self.get_current_mode()}"

                    card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
                    if state in ("DESTROY-EWASTE", "KNOWN-EWASTE") or health.startswith("FAILING"):
                        card.add_css_class("drive-card-ewaste")
                    else:
                        card.add_css_class("drive-card")

                    # Top Row: Title + Health Pill + Action Buttons
                    top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                    title_lbl = Gtk.Label(xalign=0, hexpand=True)
                    title_lbl.set_markup(f"<b>/dev/{dev}</b>   {size_h}   •   {GLib.markup_escape_text(model)}   <span alpha='75%'>(SN: {GLib.markup_escape_text(serial)})</span>")
                    top_row.append(title_lbl)

                    health_pill = Gtk.Label(label=health)
                    if health.startswith("FAILING") or state in ("DESTROY-EWASTE", "KNOWN-EWASTE"):
                        health_pill.add_css_class("pill-danger")
                    elif health.startswith("HEALTHY"):
                        health_pill.add_css_class("pill-healthy")
                    elif state == "ALREADY-WIPED":
                        health_pill.add_css_class("pill-info")
                    else:
                        health_pill.add_css_class("pill-warning")
                    top_row.append(health_pill)
                    card.append(top_row)

                    # Middle Row: Progress Bar
                    pbar = Gtk.ProgressBar(fraction=pct, show_text=False)
                    if dev in self.testing_devs:
                        pct = self.test_progress.get(dev, 0.0)
                        pbar.set_fraction(pct)
                        stat_line = f"Surface scan: {pct * 100:.1f}% (badblocks -sv)"
                    card.append(pbar)

                    # Bottom Row: Telemetry string + Buttons
                    bot_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                    stat_lbl = Gtk.Label(xalign=0, hexpand=True, label=stat_line, ellipsize=Pango.EllipsizeMode.END, max_width_chars=55)
                    stat_lbl.add_css_class("mono-stat")
                    stat_lbl.add_css_class("dim-label")
                    bot_row.append(stat_lbl)

                    btn_smart = Gtk.Button(label="SMART Health")
                    btn_smart.connect("clicked", lambda _b, d=dev: self.on_inspect_smart(d))
                    bot_row.append(btn_smart)

                    if state == "WIPING" or dev in self.testing_devs:
                        btn_stop_dev = Gtk.Button(label="Stop")
                        btn_stop_dev.add_css_class("destructive-action")
                        btn_stop_dev.connect("clicked", lambda _b, d=dev: (setattr(self, "stop_requested", True), self.run_privileged(["stop-dev", d], success_toast=f"Stopped /dev/{d}")))
                        bot_row.append(btn_stop_dev)

                    if state != "WIPING":
                        btn_test = Gtk.Button(label="Testing..." if dev in self.testing_devs else "Test")
                        btn_test.set_sensitive(dev not in self.testing_devs)
                        btn_test.connect("clicked", lambda _b, d=dev: self.on_test_drive(d))
                        bot_row.append(btn_test)

                    if cert and os.path.isfile(cert):
                        btn_cert = Gtk.Button(label="Certificate")
                        btn_cert.connect("clicked", lambda _b, c=cert: self.show_text_dialog(os.path.basename(c), open(c).read()))
                        bot_row.append(btn_cert)

                    if state != "WIPING":
                        if state in ("ALREADY-WIPED", "SUCCESS"):
                            btn_force = Gtk.Button(label="Force Re-Wipe")
                            btn_force.connect("clicked", lambda _b, d=dev: self.run_privileged(["trigger", d, "--force"], success_toast=f"Started wipe on /dev/{d}"))
                            bot_row.append(btn_force)
                        elif state not in ("DESTROY-EWASTE", "KNOWN-EWASTE"):
                            btn_wipe = Gtk.Button(label="Wipe Drive")
                            btn_wipe.add_css_class("suggested-action")
                            btn_wipe.connect("clicked", lambda _b, d=dev: self.run_privileged(["trigger", d, "--force"], success_toast=f"Started wipe on /dev/{d}"))
                            bot_row.append(btn_wipe)

                    card.append(bot_row)
                    self.drives_box.append(card)

            # 3. Rebuild Registry List
            self.reg_title.set_markup(f"<b>Recent Wipe Registry ({len(reg_rows)} drives recorded in {REG_FILE})</b>")
            r_child = self.reg_list.get_first_child()
            while r_child is not None:
                nxt = r_child.get_next_sibling()
                self.reg_list.remove(r_child)
                r_child = nxt

            if not reg_rows:
                row = Adw.ActionRow(title="No drives recorded in the registry yet", subtitle="Completed drive wipes and e-waste flags will be permanently indexed here by hardware serial number.")
                self.reg_list.append(row)
            else:
                for r in reversed(reg_rows[-10:]):
                    r_sn, r_ep, r_iso, r_mod, r_sz, r_st, r_pl, r_hl = r[:8]
                    r_cert = r[8] if len(r) > 8 else ""
                    try:
                        age_m = max(0, int((now - int(r_ep)) // 60))
                        age_s = f"{age_m}m ago" if age_m < 60 else (f"{age_m // 60}h {age_m % 60}m ago" if age_m < 1440 else f"{age_m // 1440}d ago")
                    except Exception:
                        age_s = r_iso
                    row = Adw.ActionRow(
                        title=f"{GLib.markup_escape_text(r_mod)} ({r_sz})  •  SN: {GLib.markup_escape_text(r_sn)}",
                        subtitle=f"{r_st} ({age_s})  •  Plan: {r_pl}  •  Health: {r_hl}"
                    )
                    badge = Gtk.Label(label=r_st, valign=Gtk.Align.CENTER)
                    if r_st in ("SUCCESS", "WIPE-PASS", "TEST-PASS"):
                        badge.add_css_class("pill-healthy")
                    elif r_st in ("STOPPED", "WIPE-STOPPED", "TEST-STOPPED"):
                        badge.add_css_class("pill-warning")
                    else:
                        badge.add_css_class("pill-danger")
                    row.add_suffix(badge)
                    if r_cert and os.path.isfile(r_cert):
                        btn_c = Gtk.Button(label="View Log" if r_st.startswith("TEST-") else "View Cert", valign=Gtk.Align.CENTER)
                        btn_c.connect("clicked", lambda _b, c=r_cert: self.show_text_dialog(os.path.basename(c), open(c).read()))
                        row.add_suffix(btn_c)
                    self.reg_list.append(row)

            return True

    class WipestoneApp(Adw.Application):
        def __init__(self):
            super().__init__(application_id="org.work.Wipestone")
        def do_activate(self):
            win = self.props.active_window
            if not win:
                win = WipestoneWindow(self)
            win.present()

    if __name__ == "__main__":
        app = WipestoneApp()
        sys.exit(app.run(sys.argv))
  '';

  wipestoneGui = pkgs.runCommand "wipestone-gui" {
    nativeBuildInputs = [ pkgs.makeWrapper ];
  } ''
    mkdir -p $out/bin $out/share/applications
    makeWrapper ${pyGuiEnv}/bin/python3 $out/bin/wipestone-gui \
      --add-flags "${wipestoneGuiScript}" \
      --prefix GI_TYPELIB_PATH : "${lib.makeSearchPath "lib/girepository-1.0" [
        pkgs.gtk4
        pkgs.libadwaita
        pkgs.pango.out
        pkgs.gdk-pixbuf
        pkgs.harfbuzz
        pkgs.graphene
        pkgs.glib.out
        pkgs.gobject-introspection
      ]}" \
      --prefix PATH : "/run/wrappers/bin:${lib.makeBinPath [
        wipestoneCtl
        pkgs.util-linux
        pkgs.smartmontools
      ]}"

    cat > $out/share/applications/wipestone-gui.desktop <<EOF
[Desktop Entry]
Name=Wipestone Sanitizer
Comment=Plug-and-Play Drive Sanitization & SMART Health Appliance
Exec=$out/bin/wipestone-gui
Icon=drive-harddisk-usb
Terminal=false
StartupNotify=false
Type=Application
Categories=System;Utility;
Keywords=wipe;erase;sanitize;smart;disk;usb;
EOF
  '';
in
{
  options.services.wipestone = {
    enable = lib.mkEnableOption "Plug-and-play drive sanitization & hotplug wipestone appliance";

    skipRecentlyWipedHours = lib.mkOption {
      type = lib.types.int;
      default = 24;
      description = ''
        Skip re-wiping drives whose hardware serial number was already successfully wiped
        within this many hours (recorded in /var/log/wipestone/registry.tsv). Set to 0 to
        always re-wipe, or override on-demand with 'sudo wipestone-ctl trigger <dev> --force'.
      '';
    };

    restrictToBus = lib.mkOption {
      type = lib.types.nullOr (lib.types.enum [ "usb" "sata" "nvme" ]);
      default = "usb";
      description = ''
        Restrict hotplug wiping to a specific transport bus ("usb", "sata", "nvme"),
        or set to null to allow all non-system whole disks on a dedicated wiping dock.
      '';
    };

    wipeMethod = lib.mkOption {
      type = lib.types.enum [ "quick-discard" "zero" "dod" ];
      default = "quick-discard";
      description = ''
        Sanitization method:
          - "quick-discard": NVMe Crypto Erase / SSD blkdiscard TRIM / HDD 1-pass shred+zero
          - "zero": Full zero-fill pass
          - "dod": 3-pass DoD sanitization via nwipe (shred fallback)
      '';
    };

    soundAlerts = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Emit PC speaker / console bell alerts on wipe start, completion, and errors.";
    };

    defaultArmMinutes = lib.mkOption {
      type = lib.types.int;
      default = 30;
      description = "Default auto-disarm timeout in minutes when running 'sudo wipestone-ctl arm'.";
    };

    logDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/log/wipestone";
      description = "Directory storing persistent Certificates of Media Sanitization.";
    };
  };

  config = lib.mkIf cfg.enable {
    # 1. Operator GUI, CLI & Sanitization Utilities
    environment.systemPackages = [
      wipestoneGui
      wipestoneCtl
      wipestoneWorker
      pkgs.nvme-cli
      pkgs.nwipe
      pkgs.smartmontools
    ] ++ lib.optionals pkgs.stdenv.hostPlatform.isx86_64 [
      pkgs.beep
    ];

    # Allow wheel operators to execute wipestone-ctl via GUI pkexec without repetitive password prompts
    security.polkit.enable = true;
    security.wrappers.pkexec = {
      enable = lib.mkForce true;
      setuid = true;
      owner = "root";
      group = "root";
      source = "${pkgs.polkit.bin}/bin/pkexec";
    };
    security.polkit.extraConfig = ''
      polkit.addRule(function(action, subject) {
        if (action.id == "org.freedesktop.policykit.exec" &&
            action.lookup("program") == "${wipestoneCtl}/bin/wipestone-ctl" &&
            subject.isInGroup("wheel")) {
          return polkit.Result.YES;
        }
      });
    '';

    # 2. Persistent Certificate Log Directory (world-readable so GUI can display registry & certificates)
    systemd.tmpfiles.rules = [
      "d ${cfg.logDir} 0755 root wheel -"
    ];

    # 3. Templated Systemd Wipe Worker (Triggered by Udev on Hotplug)
    systemd.services."wipestone-disk@" = {
      description = "Automated Drive Sanitization Worker for /dev/%i";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${wipestoneWorker}/bin/wipestone-disk %i";
        StandardOutput = "journal";
        StandardError = "journal";
      };
    };

    # 4. Udev Hotplug Trigger & Unplug Cleanup (Whole Disks Only — Strictly Inactive Until Armed)
    services.udev.extraRules = ''
      # Trigger templated drive sanitization worker on whole-disk hotplug.
      # Safety: Worker immediately exits 0 unless /run/wipestone-armed is active & unexpired.
      ACTION=="add", SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", KERNEL=="sd[a-z]|sd[a-z][a-z]|nvme[0-9]n[1-9]", TAG+="systemd", ENV{SYSTEMD_WANTS}="wipestone-disk@%k.service"
      # Clear transient bay state file when a disk is unplugged so completed drives only appear in the bottom Registry History.
      ACTION=="remove", SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", KERNEL=="sd[a-z]|sd[a-z][a-z]|nvme[0-9]n[1-9]", RUN+="${pkgs.coreutils}/bin/rm -f /run/wipestone-state/%k.tsv"
    '';
  };
}
