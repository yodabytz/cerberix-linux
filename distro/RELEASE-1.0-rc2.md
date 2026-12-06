# Cerberix Linux 1.0 RC2

RC2 is an opt-in test release. Keep the stable ISO and package repository
unchanged. Use a disposable VM or an independent clone, not your working VM.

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
Cerberix signing key already trusted:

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

## Build and verify

Stage the desktop package with
`bash distro/stage-desktop-package.sh /path/to/desktop-build`. Build it
with makepkg using the current Arch packaging environment. Sign the resulting
package and supply it as CERBERIX_DESKTOP_PACKAGE. Also supply the signed
startup-defaults package as CERBERIX_STARTUP_PACKAGE. Build with
CERBERIX_VERSION=1.0-rc2 and a new CERBERIX_OUTPUT_DIR. Use the detached
signatures and checksums to verify the public ISO and packages.

Keep the physical USB install and hardware compatibility validation as
separate gates for stable 1.0.
