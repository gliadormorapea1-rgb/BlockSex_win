# Hisn Windows — threat model and hardening plan

This document defines the bypass cases that must be tested before calling a control effective. It distinguishes protections against a standard Windows user from protections against a local administrator.

| Bypass attempt | Required control | Validation |
|---|---|---|
| VPN uses a non-default port or TCP/443 | Default-deny egress profile with narrowly defined network exceptions; WFP enforcement and tunnel-state monitoring | Test OpenVPN/WireGuard/IKEv2 and an HTTPS-based tunnel on alternate ports |
| VPN changes adapter name or uses a virtual NIC | Detect adapter and route changes by interface GUID/type, not display-name substring; verify routes and DNS after every network change | Rename adapter, reconnect, sleep/resume, switch Wi-Fi/Ethernet |
| IPv6 bypasses IPv4 rules | Apply equivalent IPv6 policy; detect IPv6 default routes and DNS servers | IPv6-only and dual-stack leak tests |
| DNS-over-HTTPS or DNS-over-TLS | Managed browser policies plus controlled DNS/egress policy; do not rely on a short resolver IP list | Known DoH clients, custom resolver, browser secure-DNS settings |
| Proxy, Tor bridge, SSH tunnel, remote desktop tunnel | Application execution controls + network egress policy; protocol fingerprints are supplemental only | Alternate ports, domain fronting-like HTTPS destinations, portable clients |
| User kills the UI process | Enforcement lives in Windows Service, not the UI; service recovery and health monitoring | Kill UI repeatedly; policy remains enforced |
| User kills or disables the service | Service DACL for non-admin users, recovery configuration, protected installer ownership and audit | Standard-user service stop/config/delete attempts |
| User edits local policy, hosts, or firewall rules | Authoritative policy outside the UI profile; ACL-protected state; reconcile owned rules; audit policy drift | Edit files, reset hosts, delete only managed firewall rules |
| User copies/renames a blocked EXE or runs a portable copy | AppLocker/WDAC publisher/hash/path rules, with safe allowlists; path-only rules are not sufficient by themselves | Rename, copy to Downloads/Temp/USB, alternate user profile |
| User launches an alternate browser | Managed browser allowlist and application-control policy; ensure critical Windows components remain usable | Portable browsers, renamed browser binaries |
| User changes clock or reboots into recovery modes | Server-side time source for schedules where appropriate; tamper events; protected recovery procedure | Clock rollback, sleep/resume, Safe Mode and WinRE tests |
| User attempts uninstall | Standard users cannot stop/remove service or uninstall machine-wide app; require authenticated admin recovery path | Standard-user uninstall and service-control tests |

## Design rules

1. The UI is untrusted. It can submit policy requests, but cannot be the authority that enforces them.
2. The Windows service owns policy state and applies only validated, explicitly managed rules.
3. IPC must have a strict message schema, size limits, per-command authorization, and audit records.
4. Network enforcement must cover IPv4 and IPv6, DNS, interface/route changes, and reconnect/resume events.
5. Application launch control must use Windows application-control facilities (AppLocker/WDAC where supported), not IFEO debugger tricks or process-name matching as the primary enforcement mechanism.
6. Protected-path rules must be implemented as application-control rules for executables/scripts, not by making arbitrary user folders unwritable.
7. Every enforcement feature needs a visible health state: active, degraded, unsupported, or failed. Never show “protected” merely because a setting is checked.
8. The installer must request UAC for machine-wide setup, install the service, configure recovery and service permissions, and provide a documented authenticated repair/uninstall path.

## Non-negotiable limitation

A person who controls the machine as a local administrator can ultimately take ownership, change boot configuration, use recovery media, remove drivers, or reinstall Windows. A normal Windows application cannot promise absolute uninstall prevention or zero VPN bypass against that adversary. The product can be made substantially harder to bypass for standard accounts and managed devices, but must preserve a legitimate owner-controlled recovery path.
