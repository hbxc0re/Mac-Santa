# North Pole Security Santa — All-in-One Native macOS Suite

<img width="1219" height="1073" alt="Screen Shot 2026-12-13 at 11 28 12 PM" src="https://github.com/user-attachments/assets/790db98f-8f98-4984-bc3e-73798a838dbb" />

A native SwiftUI / AppKit macOS security management suite and embedded Santa-protocol Sync Server built around **North Pole Security Santa** (`northpolesec/santa`).

## Included Capabilities
- **Overview & Agent Health**: Detects local `santactl` / `Santa.app`, shows active Client Mode (`Monitor`, `Lockdown`, `Standalone`), synced endpoints, and rule metrics. Also includes a macOS Menu Bar quick-control extra.
- **Binary & Code-Signing Inspector**: Drag-and-drop any `.app` bundle or Mach-O binary to compute SHA-256, CDHash, TeamID, SigningID, architectures, and X.509 certificate chains via macOS `Security.framework` + `CryptoKit` (and `santactl fileinfo --json` when installed), with 1-click rule creation.
- **Rules Manager**: Create, filter, enable/disable, import, and export Santa rules (`BINARY`, `CERTIFICATE`, `TEAMID`, `SIGNINGID`, `CDHASH`) across `ALLOWLIST`, `BLOCKLIST`, `SILENT_BLOCKLIST`, and `ALLOWLIST_COMPILER`, plus copyable `santactl rule` commands.
- **File Access Authorization (FAA) Builder**: Visual `WatchItems` editor (`Paths`, `IsPrefix`, `RuleType`, `AuditOnly`, `AllowReadAccess`, `BlockMessage`, `Processes`) with live XML preview and `.plist` export.
- **Events & Telemetry**: Inspect uploaded execution events from `/eventupload/<machine_id>`, create rules directly from events, and run an end-to-end 4-stage loopback sync self-test.
- **Embedded Santa HTTP Sync Server & `.mobileconfig` Generator**: Native `Network.framework` HTTP/1.1 server implementing `/preflight/<machine_id>`, `/eventupload/<machine_id>`, `/ruledownload/<machine_id>`, and `/postflight/<machine_id>`, alongside a live MDM `.mobileconfig` XML builder for `com.northpolesec.santa`.

## Build & Run

```bash
cd /Users/hbx/Antigravity/Santa

# Run tests
swift test

# Build clickable macOS .app bundle
./scripts/build-app.sh
open "build/North Pole Security Santa.app"
```

