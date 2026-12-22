# cisco-config-audit

Offline hardening check for Cisco IOS switch and router configurations. Python standard library only.

*Audit de durcissement d'une configuration Cisco IOS : accès distant, mots de passe, SNMP, ports et trunks.*

## Checks

- **Management:** Telnet, missing VTY access list, sessions that never time out, HTTP server, SSH version
- **Credentials:** `enable password`, user passwords instead of secrets, password encryption, default SNMP communities
- **Layer 2:** port security, BPDU guard, native VLAN 1 on trunks
- **Logging:** no remote syslog server

## Use

```bash
python3 audit.py samples/insecure.cfg     # lists the findings
python3 audit.py samples/hardened.cfg     # 0 findings
python3 -m unittest -v
```

Exit code: `0` clean, `1` findings, `2` unreadable file, so it can gate a CI pipeline.

## Limits

This is a text-based check of a subset of common recommendations. It does not replace a CIS Benchmark audit, and platform defaults that do not appear in the running configuration are not known to it.

Do not commit real device configurations to a repository: they contain addresses and password hashes.
