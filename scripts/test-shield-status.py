#!/usr/bin/env python3
"""Exercise Shield's status and VPN selection without a desktop or network."""

import ast
from pathlib import Path
import re
import runpy
import unittest
from unittest.mock import Mock, mock_open

SCRIPT = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin/cerberix-shield"
tree = ast.parse(SCRIPT.read_text())


def functions(command, ufw_config="ENABLED=yes\n", probe=None):
    names = {"check_firewall", "check_vpn", "vpn_action", "check_updates", "check_audit", "check_ssh",
             "check_connection", "scan_outcome", "interpret_scan_summary", "shield_status"}
    code = ast.Module(body=[node for node in tree.body
                           if isinstance(node, ast.FunctionDef) and node.name in names], type_ignores=[])
    scope = {"run_cmd": Mock(side_effect=command), "run_probe": Mock(side_effect=probe),
             "re": re, "open": mock_open(read_data=ufw_config)}
    exec(compile(code, str(SCRIPT), "exec"), scope)
    return scope


class ShieldTest(unittest.TestCase):
    def test_ufw_service_can_be_active_with_rules_disabled(self):
        scope = functions(lambda _: (0, "active"), "ENABLED=no\n")
        self.assertEqual(scope["check_firewall"](), ("bad", "UFW disabled"))

    def test_firewall_reports_missing_or_conflicting_settings_without_false_green(self):
        scope = functions(lambda _: (0, "active"), "")
        self.assertEqual(scope["check_firewall"](), ("warn", "UFW status unavailable"))
        scope = functions(lambda _: (0, "active"), "ENABLED=yes\nENABLED=no\n")
        self.assertEqual(scope["check_firewall"](), ("bad", "UFW disabled"))

    def test_firewall_service_error_cannot_return_green(self):
        scope = functions(lambda _: (1, "active"))
        self.assertEqual(scope["check_firewall"](), ("warn", "UFW enabled; service not active"))

    def test_inactive_is_not_active(self):
        scope = functions(lambda _: (3, "inactive"))
        self.assertEqual(scope["check_ssh"](), ("good", "Not running"))
        self.assertEqual(scope["check_audit"](), ("warn", "Not running"))
        self.assertEqual(scope["check_firewall"](), ("warn", "UFW enabled; service not active"))

    def test_failed_update_check_is_not_up_to_date(self):
        scope = functions(lambda _: (1, ""))
        self.assertEqual(scope["check_updates"](), ("warn", "Check failed"))

    def test_audit_service_reports_when_disabled_by_kernel(self):
        scope = functions(lambda _: (0, "active"), "quiet audit=0\n")
        self.assertEqual(scope["check_audit"](), ("warn", "Disabled by kernel option audit=0"))
        scope["run_cmd"].assert_not_called()

    def test_scan_outcomes_do_not_hide_errors_or_cancellations(self):
        outcome = functions(None)["scan_outcome"]
        marker = "All results have been written to the log file: /var/log/rkhunter.log"
        self.assertEqual(outcome("Lynis audit", 0, ""), "Completed")
        self.assertEqual(outcome("Lynis audit", 126, ""), "Authorization canceled")
        self.assertEqual(outcome("Rootkit scan", 1, "A scan could not start"), "Failed (exit 1)")
        self.assertEqual(outcome("Rootkit scan", 1, marker), "Completed; review findings")
        self.assertEqual(outcome("Rootkit scan", None, ""), "Interrupted")

    def test_scan_completion_is_not_the_same_as_clean_findings(self):
        interpret = functions(None)["interpret_scan_summary"]
        self.assertEqual(interpret("lynis", {"tests": 252, "findings": 3})[0], "review")
        self.assertEqual(interpret("rootkit", {"possible_rootkits": 0, "suspect_files": 63})[0], "warn")
        self.assertEqual(interpret("rootkit", {"possible_rootkits": 1, "suspect_files": 0})[0], "bad")
        self.assertEqual(interpret("rootkit", {"possible_rootkits": 0, "suspect_files": 0})[0], "good")
        self.assertIsNone(interpret("rootkit", {"possible_rootkits": 0}))

    def test_completed_audit_advisories_do_not_turn_shield_amber(self):
        status = functions(None)["shield_status"]
        checks = [("Firewall", "good", "UFW active"),
                  ("Lynis audit", "review", "Completed: 252 tests, 3 findings"),
                  ("Rootkit scan", "good", "Completed: 0 possible rootkits, 0 files flagged")]
        self.assertEqual(status(checks), ("good", "No active warnings. Audit findings: Lynis audit"))

    def test_real_warnings_and_failures_still_set_shield_color(self):
        status = functions(None)["shield_status"]
        checks = [("Lynis audit", "review", "Completed"),
                  ("Rootkit scan", "warn", "Files flagged")]
        self.assertEqual(status(checks), ("warn", "Review: Rootkit scan"))
        self.assertEqual(status([*checks, ("Firewall", "bad", "UFW disabled")])[0], "bad")

    def test_scan_summary_rejects_incomplete_logs_and_reports(self):
        scanner = runpy.run_path(str(SCRIPT.with_name("cerberix-scan-status")))
        finished = ("[01:00:00] Info: Start date is date\n[01:01:00] System checks summary\n"
                    "[01:01:00] Suspect files: 63\n[01:01:00] Possible rootkits: 0\n"
                    "[01:01:01] Info: End date is date\n")
        self.assertEqual(scanner["parse_rootkit"](finished), {"suspect_files": 63, "possible_rootkits": 0})
        self.assertIsNone(scanner["parse_rootkit"](finished + "[02:00:00] Info: Start date is date\n"))
        lynis = "Tests performed: 252\nLynis ended successfully.\n"
        self.assertIsNone(scanner["parse_lynis"](lynis, "warning[]=test\n"))
        self.assertEqual(scanner["parse_lynis"](lynis, "warning[]=test\nfinish=true\n"),
                         {"tests": 252, "findings": 1})

    def test_reconnect_same_systemd_tunnel(self):
        external = "a0000001-0000-4000-8000-000000000001"
        def active(command):
            if command.startswith("ip "):
                return 0, "2: named-wg: <UP>"
            if "is-active" in command:
                return 0, "active"
            if command.startswith("LC_ALL=C nmcli"):
                return 0, f"{external}:wireguard:activated"
            return 0, ""
        command, provider, name = functions(active)["vpn_action"]()
        self.assertEqual(command[-2:], ["stop", "wg-quick@named-wg.service"])
        def inactive(command):
            return 0, "" if command.startswith("ip ") else f"{external}:wireguard"
        reconnect = functions(inactive)["vpn_action"]((provider, name))
        self.assertEqual(reconnect[0][-2:], ["start", "wg-quick@named-wg.service"])

    def test_multiple_active_wireguard_links_are_ambiguous(self):
        scope = functions(lambda _: (0, "2: wg0: <UP>\n3: wg1: <UP>"))
        self.assertIsNone(scope["vpn_action"]())

    def test_networkmanager_profiles_are_selected_by_uuid(self):
        profile = "a0000001-0000-4000-8000-000000000001"
        def read(command):
            if command.startswith("ip "):
                return 0, ""
            return 0, f"{profile}:wireguard"
        command, _, _ = functions(read)["vpn_action"]()
        self.assertEqual(command, ["nmcli", "connection", "up", "uuid", profile])

    def test_no_profile_does_not_guess_wg0(self):
        scope = functions(lambda _: (0, ""))
        self.assertIsNone(scope["vpn_action"]())
        self.assertEqual(scope["check_vpn"](), ("warn", "Tunnel down"))

    def test_connection_does_not_try_https_when_name_lookup_fails(self):
        scope = functions(None, probe=[(2, "")])
        self.assertEqual(scope["check_connection"]()[:3], ("Failed", "Not run", "Name lookup failed"))
        scope["run_probe"].assert_called_once_with(["getent", "ahosts", "cerberix.org"], 5)

    def test_connection_checks_https_with_tls_verification_and_a_deadline(self):
        scope = functions(None, probe=[(0, "192.0.2.1"), (0, "200")])
        self.assertEqual(scope["check_connection"]()[:3], ("Resolved", "Responded", "Connection check passed"))
        argv, timeout = scope["run_probe"].call_args.args
        self.assertEqual(argv[:2], ["curl", "-q"])
        self.assertIn("--max-time", argv)
        self.assertNotIn("--insecure", argv)
        self.assertEqual(argv[-1], "https://cerberix.org/")
        self.assertEqual(timeout, 8)

    def test_connection_distinguishes_https_failures(self):
        for curl_result, state, finding in [
            ((0, "503"), "HTTP 503", "Server returned an error"),
            ((28, "000"), "Timed out", "HTTPS did not respond"),
            ((60, "000"), "TLS error", "Secure connection failed"),
            ((7, "000"), "Failed", "HTTPS did not respond"),
            ((None, ""), "Unavailable", "HTTPS check unavailable"),
        ]:
            with self.subTest(curl_result=curl_result):
                scope = functions(None, probe=[(0, "192.0.2.1"), curl_result])
                self.assertEqual(scope["check_connection"]()[:3], ("Resolved", state, finding))


if __name__ == "__main__":
    unittest.main(verbosity=2)
