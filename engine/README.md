# Hisn Windows native engine — first implementation milestone

This folder introduces the Windows-native service foundation. The desktop React/Electron interface is not yet connected to this service, so existing UI policy edits must **not** be described as applied system protection.

## Technology choice

- C# / .NET 8 Windows Worker Service for the privileged service and Windows integration.
- Electron remains the desktop presentation layer.
- A future kernel-level Windows Filtering Platform (WFP) callout driver may be required for stronger network enforcement and VPN-tunnel controls. A user-mode service alone cannot guarantee resistance to a local administrator or every VPN/proxy implementation.

## Implemented in this milestone

- Windows Service host named HisnWindowsEngine.
- Local named-pipe control endpoint HisnWindows.Control.
- Read-only status request.
- Administrator-identity check before changing firewall policy.
- Validated IPv4/IPv6 outbound blocking and removal using Windows Defender Firewall (netsh.exe).
- Firewall rule names are owned by the HisnWindows prefix and are deterministic per address.

## Not implemented yet

- Installer registration, service recovery configuration, service DACL hardening, and signed release.
- Electron-to-service IPC bridge and UI state reconciliation.
- Domain/DNS filtering, IPv6/DNS leak prevention, VPN adapter/tunnel policy, proxy detection, or WFP enforcement.
- Application execution control (AppLocker/WDAC policy integration), protected path policy, schedules, or tamper audit.
- A complete, tested recovery/uninstall workflow.

## Security model and limits

No Windows application can make itself absolutely impossible to uninstall by the device owner or a local administrator. This project will use legitimate elevation, service ACLs, protected configuration, audit logging, and an authenticated recovery/uninstall path. It will not hide persistence, disable security tools, or make recovery impossible.

The service grants authenticated local users access to the pipe but only exposes a read-only status operation to non-administrators. Policy-changing commands are checked against the connecting Windows identity while impersonating that client. Do not expose a privileged command without adding validation, authorization, audit logging, and tests.

VPN blocking cannot be guaranteed by a list of ports or process names: protocols can change ports, tunnel through HTTPS, use IPv6, or use custom endpoints. A robust future design needs explicit egress policy and WFP-level enforcement, plus careful allowlisting so ordinary network access is not accidentally cut off.
