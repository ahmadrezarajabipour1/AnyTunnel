# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in PivoTunnel, please open a private security advisory on GitHub or contact the repository owner directly rather than filing a public issue with exploit details.

## Security Architecture

- **LAN-Only Binding & Host Validation**: Requests are filtered to RFC1918 / loopback ranges (`ALLOWED_LAN_NETS`) with `Host` and `Origin` header validation to mitigate DNS rebinding.
- **Session & CSRF Protection**: Passwords are stored salted with PBKDF2-HMAC-SHA256. Authenticated state-changing `POST` endpoints require `HttpOnly; SameSite=Strict` session cookies, `application/json` content types, and constant-time `X-CSRF-Token` validation.
- **Content Security Policy**: The web UI sets per-request cryptographic script nonces (`__CSP_NONCE__`), `X-Frame-Options: DENY`, `nosniff`, and `no-referrer`.
- **Least-Privilege Execution**: `xray-panel` runs as an unprivileged `xraypanel` service user and only elevates via tight `sudoers` rules (`xray-apply` for profile deployment, `systemctl restart`, `iptables -nvL V2RAY`).
- **No Secrets in Version Control**: Live SSH keys (`mt_id_rsa`), password hashes (`auth.json`), sessions (`sessions.json`), AbuseIPDB API keys (`abuseipdb.json`), network settings (`network-config.json`), and V2Ray subscriptions (`v2ray-subs.json`) reside solely in `/opt/xray-panel/data/` (`0700`) and are excluded via `.gitignore`.
