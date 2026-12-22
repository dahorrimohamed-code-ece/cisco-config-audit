#!/usr/bin/env python3
"""Check a Cisco IOS configuration for common hardening mistakes."""
import argparse
import json
import re
import sys

SEVERITY = {"high": 0, "medium": 1, "low": 2}


def blocks(config):
    """Split a config into (header, [indented child lines])."""
    result = []
    for raw in config.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("!"):
            continue
        if line.startswith(" ") and result:
            result[-1][1].append(line.strip())
        else:
            result.append((line.strip(), []))
    return result


def audit(config):
    parsed = blocks(config)
    top = [header for header, _ in parsed]
    findings = []

    def add(severity, rule, where, message, fix):
        findings.append({"severity": severity, "rule": rule, "where": where, "message": message, "fix": fix})

    def has(pattern):
        return any(re.match(pattern, line) for line in top)

    if not has(r"service password-encryption$"):
        add("low", "password-encryption", "global", "Passwords are stored in clear text", "service password-encryption")
    if has(r"enable password ") or not has(r"enable (algorithm-type \S+ )?secret "):
        add("high", "enable-secret", "global", "Privileged mode is not protected by 'enable secret' alone",
            "remove 'enable password'; set 'enable secret'")
    if any(re.match(r"username \S+ .*password ", line) for line in top):
        add("medium", "user-password", "global", "Local user defined with 'password'", "username NAME secret ...")
    if has(r"ip http server$"):
        add("medium", "http-server", "global", "Unencrypted web management is enabled", "no ip http server")
    if any(re.match(r"snmp-server community (public|private)\b", line, re.I) for line in top):
        add("high", "snmp-default", "global", "Default SNMP community string", "use SNMPv3")
    if not has(r"ip ssh version 2$"):
        add("medium", "ssh-version", "global", "SSH version 2 is not enforced", "ip ssh version 2")
    if not has(r"logging (host )?\d"):
        add("low", "remote-logging", "global", "No remote syslog server", "logging host <ip>")

    for header, body in parsed:
        if header.startswith("line vty"):
            transport = next((l for l in body if l.startswith("transport input")), None)
            if transport is None or re.search(r"\b(telnet|all)\b", transport):
                add("high", "telnet", header, "Telnet is allowed or not explicitly disabled", "transport input ssh")
            if not any(l.startswith("access-class ") for l in body):
                add("medium", "vty-acl", header, "Management access is not filtered", "access-class <acl> in")
        if header.startswith("line ") and "exec-timeout 0 0" in body:
            add("medium", "exec-timeout", header, "Idle sessions never time out", "exec-timeout 10 0")
        if header.startswith("interface ") and "shutdown" not in body:
            if "switchport mode access" in body:
                if not any(l == "switchport port-security" for l in body):
                    add("medium", "port-security", header, "Access port without port security", "switchport port-security")
                if "spanning-tree bpduguard enable" not in body and not has(r"spanning-tree portfast bpduguard default$"):
                    add("low", "bpduguard", header, "Access port without BPDU guard", "spanning-tree bpduguard enable")
            if "switchport mode trunk" in body:
                native = next((l for l in body if l.startswith("switchport trunk native vlan")), None)
                if native is None or native.split()[-1] == "1":
                    add("medium", "native-vlan", header, "Trunk uses native VLAN 1",
                        "switchport trunk native vlan <unused id>")

    return sorted(findings, key=lambda f: SEVERITY[f["severity"]])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        with open(args.config, encoding="utf-8", errors="replace") as f:
            findings = audit(f.read())
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['where']}: {f['message']} -> {f['fix']}")
        print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
