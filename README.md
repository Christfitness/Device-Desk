# Device Desk

**Built by Daniel S. Cahill** · [Christ.fitness23@gmail.com](mailto:Christ.fitness23@gmail.com) · [MIT License](LICENSE)

A sign-out desk for shared work devices such as handheld scanners, ring scanners and mobile printers. Scan a device and a person to check it out, and scan the device again to check it in. Device Desk also tracks each device's IP address and whether it's online, runs network checks, and can send lock, wipe, restart and locate commands through a device-management system (MDM).

It's a single 64-bit Windows program written in Go, with no installer, no database server and no internet connection needed.

![Device Desk](docs/banner.png)

## Features

**Check-in / check-out**
- One scan box: scan the device tag (or serial number) and the person's ID, in either order. Scan the device alone to check it in.
- Works with any barcode scanner that types like a keyboard.
- Asks for confirmation when the ID isn't on the people list, or when the person already has a device of the same type.
- Overdue highlighting (the number of hours is configurable), searchable history, and CSV export.

**Inventory and people**
- Configurable device types; add devices one by one or import them from CSV.
- People list with CSV import, including an option to mark everyone missing from the file as inactive.
- Retire devices or deactivate people without losing their history.

**IP tracking and network tools**
- Each device has an IP address. A background monitor shows Online / Offline, last-seen time and response time.
- It uses ping first. If ping is blocked, it falls back to a TCP probe, where even a refused connection counts as "on the network".
- Per-device tools: ping now, check TCP ports, and open the device's web page.
- Network tools only ever target registered devices, so the app can't be used to scan other machines.

**Remote actions (via MDM)**
- Locate / sound, lock, restart, and wipe (factory reset).
- Commands go to your MDM through an HTTPS webhook. Device Desk never controls devices directly.
- **Simulated mode** for demos: actions are logged, but no device is contacted.

**Multi-user**
- Accounts with roles: **Admin**, **Operator** (check in/out, network tools) and **Viewer** (read only).
- Optional network access: other PCs connect over HTTPS and sign in.

![Device tools](docs/04-device-tools.png)

![History](docs/07-history.png)

## Quick start

1. Copy the `Device Desk` folder to the PC and double-click **Device Desk.exe**.
2. The first time, Windows SmartScreen may say "Windows protected your PC", because the program isn't code-signed. Click **More info**, then **Run anyway**.
3. Create the first admin account. This can only be done on that PC.
4. Go to **Admin → Inventory → Load demo data** to try it with made-up devices and people, or add your own.
5. To show a device as Online in the demo, edit it and set its IP to `127.0.0.1`.

The window uses Microsoft Edge in app mode; Edge is included with Windows 10 and 11. Closing the window stops the app, unless network access is on.

## Using it from other PCs

In **Admin → Settings**, turn on *Let other PCs on the network use Device Desk*. This must be done at the server PC. The settings page then lists the address to use, for example `https://10.0.20.5:47943`.

- The first visit shows a certificate warning, because the certificate was created by the server PC. Compare the fingerprint shown in Settings, then continue.
- To remove the warning, put a certificate from your IT team in `tls\cert.pem` and `tls\key.pem` in the data folder.
- Windows Firewall will ask to allow the program on first use; allow it on private/domain networks only.
- While network access is on, the app keeps running after its window closes. Stop it with **Admin → Settings → Stop Device Desk**.

## Connecting an MDM

In **Admin → Settings → Remote actions**, choose *Send to an MDM webhook* and enter an HTTPS URL and an API token. For each action, Device Desk sends:

```
POST <your URL>
Authorization: Bearer <token>
Content-Type: application/json

{ "action": "lock", "requestedBy": "admin", "requestedAt": "2026-12-04T09:15:00Z",
  "device": { "tag": "SCN-004", "type": "Handheld scanner", "serial": "…", "ip": "10.0.20.14" } }
```

`action` is one of `locate`, `lock`, `reboot` or `wipe`. Any 2xx response counts as success. Most MDMs (Intune, Workspace ONE, SOTI and others) can receive this through a small automation such as Power Automate, an Azure Function or the MDM's own API gateway.

## Data and backups

Everything is stored in `C:\ProgramData\Device Desk\`:

| File | What it is |
|---|---|
| `devicedesk.json` | Devices, people, check-outs, accounts (passwords hashed), settings |
| `audit.log` | Tamper-evident audit log |
| `backups\` | Daily copy of the data file, newest 60 kept |
| `tls\` | HTTPS certificate and key (only when network access is used) |

To restore a backup: stop Device Desk, replace `devicedesk.json` with a file from `backups\`, and start it again.

## CSV formats

Devices: `tag,type,serial,ip,notes` (`tag` and `type` are required; `type` can be the type's name).
People: `id,name,group` (`id` is required).

## Building from source

Requires Go 1.24 or newer. There are no third-party dependencies; only Go's standard library is used. The icon and version details are in `rsrc_windows_amd64.syso` (rebuild it with `python tools/mksyso.py rsrc_windows_amd64.syso`, which needs Pillow).

```
set GOOS=windows
set GOARCH=amd64
go build -trimpath -ldflags "-H windowsgui -s -w" -o "Device Desk.exe" .
```

Command-line options: `-data <folder>`, `-port 47900` (local window), `-netport 47943` (HTTPS), `-nowindow`.

## Project layout

| File | Purpose |
|---|---|
| `main.go` | Startup, local + HTTPS listeners, window, shutdown |
| `server.go` | Security headers, sign-in check, roles, CSRF, routing |
| `handlers.go` | Sign-in, check-out/in, history, network tools, remote actions |
| `admin.go` | Inventory, people, device types, accounts, settings, demo data |
| `auth.go` | Password hashing, sessions, login throttling |
| `store.go` | Data model, atomic saves, rollback, backups |
| `audit.go` | Hash-chained audit log |
| `netmon.go` | IP monitor, ping/TCP probe, port checks |
| `remote.go` | MDM webhook connector |
| `tlscert.go` | Self-signed certificate creation |
| `platform_windows.go` | Edge window, ping.exe, DPAPI encryption |
| `web/` | The interface (HTML, CSS, JavaScript; no frameworks) |

See [SECURITY.md](SECURITY.md) for the security design.

## Author

**Daniel S. Cahill**
Email: [Christ.fitness23@gmail.com](mailto:Christ.fitness23@gmail.com)
GitHub: [Christfitness](https://github.com/Christfitness)

## License

Copyright (c) 2026 Daniel S. Cahill. Released under the [MIT License](LICENSE).
