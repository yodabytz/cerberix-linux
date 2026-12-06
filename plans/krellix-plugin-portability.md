# Krellix plugin portability

Every plugin targets Linux, FreeBSD, macOS (Intel and Apple silicon), and
Windows. Use one plugin ID and settings schema. Keep presentation, theme
asset keys, and fallbacks shared; isolate OS-specific collection and control
behind a backend. An unavailable device, service, or permission is not an
unsupported OS and must not be displayed as a successful reading.

## Release checks

For a plugin update, record the source revision and matching host API/ABI for
each package. Exercise the packaged plugin on each target: load it, toggle it
without a restart, confirm settings persistence and theme overrides, and test
missing dependencies. Plugins that consume remote telemetry must use that
host's data, never silently substitute local readings. Verify optional client
devices and integrations on supported hardware where fixtures are insufficient.

Publish signed packages before repository metadata. Check the package managers,
direct download links, and release manifests against the tested artifacts. Do
not label a target verified solely because a binary compiled or a factory loaded.

## Gaps found in the current release

- KrellWiFi's Linux package is built from a separate source snapshot and uses
  NetworkManager. The shared repository has a separate Windows target; no
  verified macOS or FreeBSD backend/package has been identified.
- KrellTheme is shipped as a Linux preview and as Intel and Apple silicon
  downloads. Its Windows and FreeBSD builds are not verified.
- The FreeBSD host has been built and tested separately. A complete
  plugin-by-plugin FreeBSD runtime and packaging pass is still required.
- Version labels alone do not prove feature parity. The Windows preview.19
  KrellHealth archive originally reused an older renderer while the same
  status-artwork implementation was already present in shared source.
