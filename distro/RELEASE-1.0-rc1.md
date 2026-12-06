# Cerberix Linux 1.0 RC1

Keep the stable ISO, package repository, and current users on their existing
channel. Do not update or snapshot a user's working VM to test the candidate.

The signed x86-64 candidate is available as an
[ISO](https://cerberix.org/download/testing/1.0-rc1/cerberix-linux-1.0-rc1-x86_64.iso),
with a [SHA-256 checksum](https://cerberix.org/download/testing/1.0-rc1/cerberix-linux-1.0-rc1-x86_64.iso.sha256)
and [detached signature](https://cerberix.org/download/testing/1.0-rc1/cerberix-linux-1.0-rc1-x86_64.iso.sig).
The full public ISO was downloaded and compared with the signed local artifact.

## Build

Verify the signed `cerberix-startup-defaults` package against the Cerberix
signing key. Build the actual candidate with that package embedded:

```bash
CERBERIX_VERSION=1.0-rc1 \
CERBERIX_OUTPUT_DIR="$PWD/output/releases/1.0-rc1" \
CERBERIX_STARTUP_PACKAGE=/path/to/cerberix-startup-defaults-0.1.3-3-any.pkg.tar.zst \
  bash distro/build.sh
```

The output is named `cerberix-linux-1.0-rc1-x86_64.iso`. The build refuses
to overwrite an existing candidate or stable file. The startup package and
its detached signature must be available side by side.

## What changed

- A fresh install requires an unused whole disk and exact erase confirmation,
  then verifies a matching nonempty user password before partitioning.
- Fresh installs use official Arch repositories. The live installer no
  longer requires Chaotic-AUR or a keyserver. Existing installations keep
  their configured repositories.
- Fresh installs enable UFW and leave SSH off until explicitly enabled.
  The root account is not assigned the desktop user's password.
- New systems receive the signed startup defaults, including the changes
  for Docker and syslog-ng. Existing systems continue to receive package
  updates through pacman, not through the ISO installer.
- Shield distinguishes a WireGuard interface that is up from a verified
  VPN connection, and retries the selected profile rather than guessing
  `wg0`. A UFW config that disables the firewall no longer shows as active.

## Upgrade testing

Build and sign `cerberix-branding-1.0rc1-1-any.pkg.tar.zst` and add it to
an isolated `cerberix-rc` repository. Keep it out of `cerberix-extra` until
the final release. Use the signed stable startup-defaults package in the
test repository as needed. On a test clone, add the RC repository above
`cerberix-extra`, then use `pacman -Syu cerberix-branding`. This updates
the distro identity and packaged defaults but does not yet migrate the
unpackaged desktop tools from a pre-1.0 installation.

The signed, opt-in package repository is separate from the default repo:

```ini
[cerberix-rc]
SigLevel = Required
Server = https://repo.cerberix.org/testing/cerberix/1.0-rc1/$arch/
```

On a disposable QEMU guest installed from 0.1.3, the signed upgrade and
subsequent UEFI reboot passed. Test fixtures in the user's home, XFCE settings,
UFW rules, and the WireGuard profile matched their pre-upgrade hashes after
reboot. The upgrade preserved the old installation's disabled UFW service;
enabling UFW by default is a fresh-install policy, not an upgrade override.

## RC1 verification

The signed ISO was installed in disposable QEMU guests using BIOS and UEFI.
Both installs rejected a CD-ROM target and an ambiguous erase confirmation.
Both booted from their installed GRUB without the ISO, started LightDM, kept
SSH disabled, and had UFW active. In both guests, Shield's action selected the
same `wg-quick` service to stop and restart. Test traffic through the WireGuard
peer resumed; DNS and HTTPS worked with UFW still active. The XFCE welcome
dialog was verified in both guests. Seventeen automated checks also passed.

This is a test release, not a claim of Secure Boot or physical hardware
compatibility. A real USB install and packaging of pre-1.0 desktop tools for
in-place upgrades are still needed before stable 1.0.

## Publish gates

- Boot the signed ISO through both UEFI and BIOS firmware, and install onto
  a blank disk. Reboot without the ISO and verify LightDM, an XFCE session,
  the first-boot dialog, and the firewall. Keep Secure Boot distinct from
  UEFI; don't advertise it unless explicitly validated.
- On a disposable 0.1.3 installation, test a full signed package upgrade and
  compare user files, desktop preferences, firewall rules, and VPN profile
  hashes. Check a second boot for regressions.
- Test Shield with a disposable WireGuard profile: disconnect, reconnect,
  restore DNS/HTTPS, and keep the firewall active through the cycle.
- Before stable 1.0, perform at least one install from USB on real hardware.
- Publish only the verified candidate under a versioned testing path.
  Verify the downloaded ISO with both its detached signature and checksum.
  Leave the stable download and repository unchanged.

## Recovery

Keep a backup or snapshot outside the disk under test. For a boot failure,
start the signed live ISO and inspect the installed disk from the live
terminal; do not rerun the installer against a disk with data to keep. For
a failed update, record the pacman error and keep package signature checking
enabled. Do not use a partial upgrade or a blanket overwrite to hide conflicts.
