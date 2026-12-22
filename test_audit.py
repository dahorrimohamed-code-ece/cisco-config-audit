import unittest

from audit import audit


def load(name):
    with open(f"samples/{name}.cfg", encoding="utf-8") as f:
        return f.read()


class AuditTests(unittest.TestCase):
    def test_insecure_sample(self):
        rules = {f["rule"] for f in audit(load("insecure"))}
        self.assertEqual(rules, {
            "password-encryption", "enable-secret", "user-password", "http-server", "snmp-default",
            "ssh-version", "remote-logging", "telnet", "vty-acl", "exec-timeout", "port-security",
            "bpduguard", "native-vlan",
        })

    def test_hardened_sample_is_clean(self):
        self.assertEqual(audit(load("hardened")), [])

    def test_shutdown_ports_are_skipped(self):
        config = load("hardened") + "interface FastEthernet0/2\n switchport mode access\n shutdown\n"
        self.assertEqual(audit(config), [])


if __name__ == "__main__":
    unittest.main()
