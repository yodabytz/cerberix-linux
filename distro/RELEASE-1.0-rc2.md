# Cerberix Linux 1.0 RC2

RC2 is an opt-in test release. Keep the stable ISO and package repository
unchanged. Use a disposable VM or an independent clone, not your working VM.

[Download the x86-64 ISO](https://cerberix.org/download/testing/1.0-rc2/cerberix-linux-1.0-rc2-x86_64.iso)
and verify its [SHA-256 checksum](https://cerberix.org/download/testing/1.0-rc2/cerberix-linux-1.0-rc2-x86_64.iso.sha256)
and [detached signature](https://cerberix.org/download/testing/1.0-rc2/cerberix-linux-1.0-rc2-x86_64.iso.sig).

## Desktop package update

The original RC2 ISO contains desktop package revision 1. Install
`cerberix-desktop 1.0rc2-4` from the signed RC2 repository before using
Shield's firewall control. Enable Firewall now preserves existing rules
and checks UFW's result. Disable Firewall requires confirmation and no
longer relies on the state of a one-shot systemd service to decide what to do.

The scan buttons show progress, authorization cancellation, and their last
observed outcome. The tray also reads a root-owned summary of a verified
completed scan; it will not treat a changed or incomplete log as a passed
scan. A Lynis checkmark means the audit completed. Its findings stay visible
in the panel and tooltip without making the badge amber by themselves. Active
warnings, including rootkit flags, still turn the badge amber; failed checks
marked critical turn it red. **Audit service** is the independent auditd daemon; the kernel
option `audit=0` prevents that service from starting but does not prevent
Lynis from running. On desktops without a Polkit authentication agent,
run the scans from a terminal with administrator authorization.

An older VMware clone with AppArmor ordered after BPF produced audit
startup failures when kernel auditing was enabled. The clone was retested
with AppArmor ordered before BPF, as in the RC installer. Both modules
remained loaded, auditd wrote a test event, and no kernel audit events
were lost during the check. The desktop package does not change an
existing installation's bootloader configuration.

## Desktop

- Shield opens the Control Room from the tray. It shows local firewall, VPN,
  updates and other checks. Check connection runs a name lookup and a TLS-
  verified HTTPS request to cerberix.org only when clicked.
- A WireGuard interface does not confirm a peer handshake or the route taken
  by a request. The connection check never changes any firewall or VPN setting.
- Search the XFCE menu for **Window Snapping**. The guide describes the
  current defaults and opens the window-manager settings without changing
  any user key bindings.

## Upgrade from an earlier build

Add this section above the normal repositories on a test clone with the
Cerberix signing key already trusted. If the clone has an RC1 section,
update that section's URL instead of adding a second `[cerberix-rc]`:

```ini
[cerberix-rc]
SigLevel = Required
Server = https://repo.cerberix.org/testing/cerberix/1.0-rc2/$arch/
```

Run `sudo pacman -Syu cerberix-branding`. This installs the signed
desktop package along with the release identity. The new Control Room menu
entry works without replacing older files in /usr/local or changing
autostart. On a fresh RC2 installation the new Shield is already the tray
app. On an upgraded installation, to use the new Shield tray at login, edit
the existing Cerberix Shield entry in XFCE **Session and Startup** to use
`/usr/bin/cerberix-shield`. Do not add a second entry. Log out and back in.

## Upgrade verification

A VMware clone of an existing 0.1.3 workstation was upgraded using the
signed RC2 packages and a full pacman transaction. XFCE preferences, UFW
rules, WireGuard profiles and the original unpackaged Shield files matched
their pre-upgrade hashes. The new Shield registered in the XFCE tray and
opened one Control Room window. A live HTTPS check and the snapping guide
both worked. After testing, the clone's existing tray autostart was pointed
at the signed package, without adding another tray entry.

Both reboots returned to RC2 with UFW active, the original WireGuard
configuration preserved, and no failed systemd units. Docker responded and
journald recorded a test message. The clone's existing tunnel was not used
as a disconnect target.

## Clean install verification

The ISO booted through the BIOS and UEFI menus and installed onto separate
blank QEMU disks. Each installed system booted from GRUB without the ISO
and started LightDM with UFW active and SSH disabled. The pacman-managed
desktop package passed integrity checks, and its two XFCE launchers pointed
at the installed binaries. The UEFI guest displayed the updated XFCE welcome
dialog. In both guests, Shield stopped and restarted a disposable WireGuard
service, and peer traffic resumed while UFW remained active. All 23 automated
checks passed.

## Build and verify

Stage the desktop package with
`bash distro/stage-desktop-package.sh /path/to/desktop-build`. Build it
with makepkg using the current Arch packaging environment. Sign the resulting
package and supply it as CERBERIX_DESKTOP_PACKAGE. Also supply the signed
startup-defaults package as CERBERIX_STARTUP_PACKAGE. Build with
CERBERIX_VERSION=1.0-rc2 and a new CERBERIX_OUTPUT_DIR. Use the detached
signatures and checksums to verify the public ISO and packages.

For future ISO builds from this branch, also set `CERBERIX_SCOUT_PACKAGE`
to the current `scout` x86_64 package from the signed
[`cerberix-extra` repository](https://repo.cerberix.org/x86_64/), with its
matching `.sig` alongside it. The installer verifies the bundled package
and installs it by default. After a clean install, check `pacman -Q scout`
and open **Scout** from the XFCE menu. The original RC2 download is unchanged.

Keep the physical USB install and hardware compatibility validation as
separate gates for stable 1.0.
