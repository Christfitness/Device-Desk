# Security design

*Device Desk by Daniel S. Cahill.*

Device Desk was built to be safe to run on a work network. This page lists what it does and what it deliberately leaves to the network and the operating system.

## Accounts and passwords
- Passwords are hashed with **PBKDF2-HMAC-SHA256 at 600,000 iterations** (the OWASP recommendation), with a random salt per user. Plaintext passwords are never stored or logged.
- Password rules: at least 12 characters, three of four character classes, and the password can't contain the username.
- Hash comparison is constant-time. A sign-in with an unknown username takes as long as one with a real username, so attackers can't tell which usernames exist.
- **Lockout:** after 5 failed sign-ins (per IP address and per username), sign-in is locked for 1, 2, 4 … up to 30 minutes.
- Accounts created or reset by an admin must choose a new password at the next sign-in.
- Changing a password, changing a role, disabling an account or deleting it signs that user out everywhere.
- There is always at least one active admin; admins can't demote, disable or delete themselves.

## Sessions and requests
- Session tokens are 256-bit random values, stored server-side as SHA-256 hashes. They expire after the configured idle time (default 60 minutes) and after 12 hours at most.
- Session cookies are `HttpOnly` and `SameSite=Strict`. Over HTTPS they're also `Secure` with the `__Host-` prefix.
- **CSRF protection:** every change needs a per-session token in a header and a same-origin `Origin` header.
- Requests are checked strictly: unknown JSON fields are rejected, request sizes are capped, and every text field is length-limited and stripped of control characters.
- **Role checks happen on the server for every API call.** Hiding a button in the interface is never the only protection.

## Browser hardening
- A strict Content Security Policy allows only the app's own scripts and styles: no inline scripts, `eval` or outside sources.
- The interface builds every element with `textContent`. Data is never inserted as HTML, so stored text can't run as code (no XSS).
- Other headers: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`, and HSTS over HTTPS.
- The local window's server checks the `Host` header, which blocks DNS-rebinding attacks.
- CSV exports neutralise spreadsheet formula injection (cells starting `= + - @`).

## Network
- By default the app listens on **127.0.0.1 only**, so nothing else on the network can reach it.
- Network access is off by default and can only be turned **on** from the server PC. It uses **TLS 1.2+** (TLS 1.3 preferred) with an ECDSA P-256 certificate. You can replace the certificate with one from your IT team.
- These can only be done at the server PC: creating the first admin account, stopping the server, and opening the data folder.
- Ping and port checks only work on registered devices, with a strictly validated IP address. They are run without a shell (no command injection) and limited to 20 ports. The app can't be used to scan the network.

## Remote actions
- Admin-only. Lock, restart and wipe require the admin to re-enter their password; wipe also requires typing the device tag.
- Wrong passwords are throttled.
- The MDM webhook must use HTTPS (plain HTTP is allowed only to the same PC), and redirects aren't followed.
- The MDM API token is encrypted with **Windows DPAPI** (machine scope) and is never sent back to the browser.

## Audit log
- Every sign-in (successful or failed), check-out, check-in, network check, remote action, inventory change, account change, setting change and export is logged with user, source IP and time.
- Entries are **hash-chained with SHA-256**. *Admin → Audit log → Verify integrity* finds any edited or deleted entry and reports where the chain breaks.
- This is tamper-*evident*, not tamper-*proof*. Someone with write access to the data folder could rewrite the whole chain or cut entries off the end. For stronger guarantees, forward the log to a SIEM.

## Data on disk
- Saves are atomic (write to a temporary file, then rename), so a crash or power cut can't leave a half-written file. A failed save rolls back the change in memory.
- Files are created with owner-only permissions where Windows supports it.
- **Recommended:** restrict `C:\ProgramData\Device Desk` to the account that runs the app and to administrators.

## Supply chain
- No third-party packages: only Go's standard library is used. The interface uses no frameworks or CDNs, and nothing is downloaded at runtime.

## Known limits
- The program isn't code-signed, so SmartScreen warns on first run. Signing it with your company's code-signing certificate removes the warning.
- Sessions are kept in memory, so restarting the app signs everyone out.
- The self-signed certificate causes a browser warning until it's replaced or trusted.

## Reporting a security issue

Please email Daniel S. Cahill at [Christ.fitness23@gmail.com](mailto:Christ.fitness23@gmail.com) rather than opening a public issue.
