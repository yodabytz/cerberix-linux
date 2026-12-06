#!/usr/bin/env python3
"""Exercise Shield's status and VPN selection without a desktop or network."""

import ast
from pathlib import Path
import re
import unittest
from unittest.mock import Mock, mock_open

SCRIPT = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin/cerberix-shield"
tree = ast.parse(SCRIPT.read_text())


def functions(command, ufw_config="ENABLED=yes\n"):
    names = {"check_firewall", "check_vpn", "vpn_action", "check_updates", "check_audit", "check_ssh"}
    code = ast.Module(body=[node for node in tree.body
                           if isinstance(node, ast.FunctionDef) and node.name in names], type_ignores=[])
    scope = {"run_cmd": Mock(side_effect=command), "re": re, "open": mock_open(read_data=ufw_config)}
    exec(compile(code, str(SCRIPT), "exec"), scope)
    return scope


class ShieldTest(unittest.TestCase):
    def test_ufw_service_can_be_active_with_rules_disabled(self):
        scope = functions(lambda _: (0, "active"), "ENABLED=no\n")
        self.assertEqual(scope["check_firewall"](), ("bad", "UFW disabled"))

    def test_inactive_is_not_active(self):
        scope = functions(lambda _: (3, "inactive"))
        self.assertEqual(scope["check_ssh"](), ("good", "Not running"))
        self.assertEqual(scope["check_audit"](), ("warn", "Not running"))
        self.assertEqual(scope["check_firewall"](), ("warn", "UFW not running"))

    def test_failed_update_check_is_not_up_to_date(self):
        scope = functions(lambda _: (1, ""))
        self.assertEqual(scope["check_updates"](), ("warn", "Check failed"))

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
