#!/usr/bin/env python3
"""Offline regression tests for the ISO and installer startup defaults."""
import os, pathlib, subprocess, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
class StartupDefaults(unittest.TestCase):
    def check_overlay(self, root):
        return subprocess.run(["bash", str(ROOT / "distro/check-image-state.sh"), str(root)], capture_output=True).returncode
    def test_clean_overlay(self):
        self.assertEqual(self.check_overlay(ROOT / "rootfs"), 0)
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "etc/machine-id"
            p.parent.mkdir(); p.touch()
            self.assertEqual(self.check_overlay(tmp), 0)
    def test_runtime_state_rejected_without_deletion(self):
        for name in ("var/log/journal/test/system.journal", "var/lib/syslog-ng/syslog-ng.persist", "etc/machine-id"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                p = pathlib.Path(tmp) / name
                p.parent.mkdir(parents=True); p.write_text("runtime-state")
                self.assertNotEqual(self.check_overlay(tmp), 0)
                self.assertEqual(p.read_text(), "runtime-state")
    def test_firstboot_only_shows_once_per_desktop_user(self):
        script = ROOT / "rootfs/usr/local/bin/cerberix-firstboot"
        with tempfile.TemporaryDirectory() as tmp:
            home = pathlib.Path(tmp)
            autostart = home / ".config/autostart/cerberix-firstboot.desktop"
            autostart.parent.mkdir(parents=True)
            autostart.touch()
            marker = home / ".config/cerberix/.firstboot-done"
            calls = home / "dialog-calls"
            launcher = home / "zenity"
            launcher.write_text('#!/bin/sh\nprintf "%s\\n" shown >> "$HOME/dialog-calls"\n')
            launcher.chmod(0o755)
            env = {**os.environ, "HOME": tmp, "DISPLAY": "",
                   "PATH": f"{tmp}:{os.defpath}"}
            subprocess.run(["bash", str(script)], env=env, check=True)
            self.assertFalse(marker.exists())
            self.assertTrue(autostart.exists())
            self.assertFalse(calls.exists())
            env["DISPLAY"] = ":qa-test"
            for _ in range(2):
                subprocess.run(["bash", str(script)], env=env, check=True)
            self.assertTrue(marker.exists())
            self.assertFalse(autostart.exists())
            self.assertEqual(calls.read_text(), "shown\n")
    def test_both_build_entrypoints_check_overlays(self):
        for name in ("distro/build.sh", "distro/build-iso.sh"):
            s = (ROOT / name).read_text()
            self.assertIn("/check-image-state.sh", s)
            self.assertLess(s.index("/check-image-state.sh"), s.index("cp -a"))
    def test_snapping_guide_is_in_iso_and_installed_menu(self):
        launcher = ROOT / "rootfs/usr/share/applications/cerberix-window-snapping.desktop"
        script = ROOT / "rootfs/usr/local/bin/cerberix-window-snapping"
        self.assertTrue(os.access(script, os.X_OK))
        self.assertIn("Exec=/usr/local/bin/cerberix-window-snapping\n", launcher.read_text())
        build = (ROOT / "distro/build-iso.sh").read_text()
        self.assertIn('["/usr/local/bin/cerberix-window-snapping"]="0:0:0755"', build)
        self.assertIn("cp /usr/share/applications/cerberix-*.desktop", build)
        self.assertIn("Window Snapping", (script.parent / "cerberix-firstboot").read_text())
        subprocess.run(["bash", "-n", str(script)], check=True)
    def test_snapping_guide_opens_settings_only_on_accept(self):
        script = ROOT / "rootfs/usr/local/bin/cerberix-window-snapping"
        with tempfile.TemporaryDirectory() as tmp:
            test_dir = pathlib.Path(tmp)
            opened = test_dir / "opened"
            for name, body in (
                ("zenity", 'exit "$DIALOG_RESULT"\n'),
                ("xfwm4-settings", 'touch "$OPENED"\n'),
            ):
                command = test_dir / name
                command.write_text("#!/bin/sh\n" + body)
                command.chmod(0o755)
            env = {**os.environ, "PATH": f"{tmp}:{os.defpath}", "OPENED": str(opened)}
            subprocess.run(["bash", str(script)], env={**env, "DIALOG_RESULT": "1"}, check=True)
            self.assertFalse(opened.exists())
            subprocess.run(["bash", str(script)], env={**env, "DIALOG_RESULT": "0"}, check=True)
            self.assertTrue(opened.exists())
    def test_installer_copies_retention(self):
        build = (ROOT / "distro/build-iso.sh").read_text()
        generated = build.split("<< 'INSTEOF'\n", 1)[1].split("\nINSTEOF", 1)[0]
        legacy = (ROOT / "distro/airootfs/usr/local/bin/cerberix-install").read_text()
        for s in (generated, legacy):
            self.assertIn("install -Dm644 /etc/systemd/journald.conf.d/60-cerberix-retention.conf", s)
            self.assertIn("/mnt/etc/systemd/journald.conf.d/60-cerberix-retention.conf", s)
            subprocess.run(["bash", "-n"], input=s, text=True, check=True)
    def test_candidate_build_does_not_replace_an_iso(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = pathlib.Path(tmp) / "cerberix-linux-1.0-rc1-x86_64.iso"
            existing.write_bytes(b"protected")
            result = subprocess.run(
                ["bash", str(ROOT / "distro/build.sh")],
                env={**os.environ, "CERBERIX_VERSION": "1.0-rc1",
                     "CERBERIX_OUTPUT_DIR": tmp},
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Refusing to overwrite", result.stderr)
            self.assertEqual(existing.read_bytes(), b"protected")
    def test_generated_installer_safety_defaults(self):
        build = (ROOT / "distro/build-iso.sh").read_text()
        installer = build.split("<< 'INSTEOF'\n", 1)[1].split("\nINSTEOF", 1)[0]
        first_write = installer.index('parted -s "$DISK" mklabel')
        self.assertLess(installer.index('[[ "$CONFIRM" == "ERASE $DISK" ]]'), first_write)
        self.assertLess(installer.index('lsblk -nro MOUNTPOINTS "$DISK"'), first_write)
        self.assertNotIn('lsblk -lnro', installer)
        self.assertIn("systemctl enable ufw", installer)
        self.assertNotIn("systemctl enable sshd", installer)
        self.assertNotIn("keyserver.ubuntu.com", installer)
    def test_rc2_uses_pacman_managed_desktop_paths(self):
        build = (ROOT / "distro/build-iso.sh").read_text()
        installer = build.split("<< 'INSTEOF'\n", 1)[1].split("\nINSTEOF", 1)[0]
        self.assertIn("*/cerberix-shield|*/cerberix-firstboot|*/cerberix-window-snapping|*/cerberix-firewall|*/cerberix-scan-status) continue", installer)
        self.assertIn("/mnt/etc/skel/.config/autostart/cerberix-{firstboot,shield}.desktop", installer)
        package = (ROOT / "packaging/cerberix-extra/cerberix-desktop/PKGBUILD").read_text()
        self.assertIn('$pkgdir/usr/bin/$name', package)
        self.assertNotIn('$pkgdir/usr/local/bin', package)
        self.assertNotIn('install=', package)
    def test_installer_verifies_bundled_packages_before_install(self):
        build = (ROOT / "distro/build-iso.sh").read_text()
        block = build.split("<<'PKGEOF'\n", 1)[1].split("\nPKGEOF", 1)[0]
        self.assertTrue(block.startswith("cd /var/lib/cerberix/install\n"))
        mocks = '''
pacman-key() {
    if [[ "$1" != --verify ]]; then return 0; fi
    printf 'verify %s %s\\n' "$2" "$3"
    [[ "$3" != "$FAIL_PACKAGE" ]]
}
pacman() { printf 'install %s\\n' "$*"; }
grep() { return 0; }
'''
        script = mocks + block.split("\n", 1)[1]
        scout = "./scout.pkg.tar.zst"
        defaults = "./startup-defaults.pkg.tar.zst"
        desktop = "./desktop.pkg.tar.zst"
        for packages in ([scout], [scout, defaults, desktop]):
            with self.subTest(packages=packages), tempfile.TemporaryDirectory() as tmp:
                for package in packages:
                    (pathlib.Path(tmp) / package).touch()
                result = subprocess.run(
                    ["bash", "-e"], input=script, cwd=tmp, text=True, capture_output=True,
                    env={**os.environ, "FAIL_PACKAGE": ""},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    *(f"verify {p}.sig {p}" for p in packages),
                    "install -U --noconfirm " + " ".join(packages),
                ])
                result = subprocess.run(
                    ["bash", "-e"], input=script, cwd=tmp, text=True, capture_output=True,
                    env={**os.environ, "FAIL_PACKAGE": packages[-1]},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("install ", result.stdout)
    def test_firewall_actions_preserve_policy_and_verify_result(self):
        program = ROOT / "rootfs/usr/local/bin/cerberix-firewall"
        script = program.read_text()
        subprocess.run(["bash", "-n", str(program)], check=True)
        self.assertNotIn("reset", script)
        self.assertNotIn(" default ", script)
        self.assertIn("ufw --force enable", script)
        self.assertIn("ufw disable", script)
        self.assertIn("ufw status", script)
        legacy = (program.parent / "cerberix-fw-setup").read_text()
        self.assertIn("cerberix-firewall enable", legacy)
        self.assertNotIn("ufw --force reset", legacy)
    def test_scheduled_rootkit_uses_private_temporary_storage(self):
        program = ROOT / "rootfs/usr/local/bin/cerberix-rkhunter-check"
        script = program.read_text()
        self.assertIn("mktemp -d /run/cerberix-rkhunter.", script)
        self.assertNotIn("/tmp/rkhunter-scan", script)
        self.assertNotIn("--propupd", script)
        self.assertIn('"$helper" run rootkit', script)
        self.assertIn('exit "$rc"', script)
        schedule = ROOT / "packaging/cerberix-extra/cerberix-desktop/70-desktop-scan.conf"
        self.assertIn("ExecStart=/usr/bin/cerberix-rkhunter-check", schedule.read_text())
    def test_retention_and_scan_schedule(self):
        s = (ROOT / "rootfs/etc/systemd/journald.conf.d/60-cerberix-retention.conf").read_text()
        self.assertIn("SystemMaxUse=128M", s); self.assertIn("RuntimeMaxUse=64M", s)
        timer = (ROOT / "rootfs/etc/systemd/system/cerberix-rkhunter.timer").read_text()
        self.assertIn("OnBootSec=30min", timer); self.assertIn("OnUnitActiveSec=1d", timer)
        self.assertNotIn("Persistent=true", timer); self.assertNotIn("OnCalendar=", timer)
        self.assertNotIn("tomorrow 03:00", (ROOT / "rootfs/usr/local/bin/cerberix-rkhunter-check").read_text())
    def test_shell_syntax(self):
        for name in ("distro/build.sh", "distro/build-iso.sh", "distro/check-image-state.sh", "rootfs/usr/local/bin/cerberix-rkhunter-check"):
            subprocess.run(["bash", "-n", str(ROOT / name)], check=True)
    def test_background_services_preserve_lifecycle(self):
        package = ROOT / "packaging/cerberix-extra/cerberix-startup-defaults"
        for service, filename in (
            ("syslog-ng@default", "60-background-logger.conf"),
            ("docker", "60-background-docker.conf"),
        ):
            with self.subTest(service=service):
                directives = [line for line in (package / filename).read_text().splitlines()
                              if line and not line.startswith("#")]
                self.assertEqual(directives, [
                    "[Unit]", "DefaultDependencies=no", "Requires=sysinit.target",
                    "After=sysinit.target basic.target", "Conflicts=shutdown.target",
                    "Before=shutdown.target",
                ])
                self.assertIn(
                    f"/{service}.service.d/{filename}",
                    (package / "PKGBUILD").read_text(),
                )
if __name__ == "__main__":
    unittest.main(verbosity=2)
