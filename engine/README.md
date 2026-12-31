# Hisn Windows — Native Protection Engine

The Windows desktop application has one user-facing installer and one Windows service. Electron is the control UI; the service remains independent so enforcement can continue when the UI closes.

## Runtime architecture

- **Desktop UI:** Electron + React.
- **Protection service:** .NET 8 Windows Worker Service named `HisnWindowsEngine`, running as LocalSystem after an elevated machine-wide installation.
- **Local IPC:** `HisnWindows.Control` named pipe. The service accepts multiple pipe clients, while serializing command execution to keep policy mutations ordered. The desktop client retries transient pipe-startup and busy-pipe failures.
- **Uninstall authorization:** a small WinForms helper. It uses the same installed .NET Desktop Runtime as the service rather than carrying a second self-contained runtime.
- **Persistent state:** `%ProgramData%\HisnWindows`; application upgrades must preserve this directory.

## Build and publish

Both .NET components are framework-dependent single-file apphosts. The installer checks for .NET 8 Desktop Runtime x64 and downloads the official Microsoft installer only when needed. The downloaded installer signature is verified before execution.

```powershell
dotnet publish engine/Hisn.Engine/Hisn.Engine.csproj --configuration Release --runtime win-x64 --self-contained false -p:PublishSingleFile=true --output engine/publish
dotnet publish engine/Hisn.UninstallGuard/Hisn.UninstallGuard.csproj --configuration Release --runtime win-x64 --self-contained false -p:PublishSingleFile=true --output engine/uninstall-publish
```

## Implemented service responsibilities

- Authenticated administrator password verification and rotation, with DPAPI-protected credential storage and expiring in-memory sessions.
- Managed Windows hosts entries and periodic reassertion.
- Process termination for configured executable names/paths, with protected Windows process exclusions.
- Managed Chrome and Edge policy settings with periodic reassertion.
- Firewall, DNS, and VPN-related policy operations where the corresponding manager reports success.

The UI must not present a selected option as proof that its Windows enforcement succeeded. Always inspect the command result and test the behavior on the target Windows build.

## Security boundaries

A standard user should not be able to modify service-owned state or issue privileged policy commands. The pipe is local and commands are validated/authorized by the service. The UI is not trusted as an authorization boundary.

A local Windows administrator or device owner can ultimately take control of the machine, change boot configuration, use recovery media, remove the service, or reinstall Windows. This product does not claim absolute tamper-proofing or kernel-level network enforcement. Stronger application control requires supported Windows AppLocker/WDAC policies; stronger network enforcement may require Windows Filtering Platform integration and dedicated bypass testing.
