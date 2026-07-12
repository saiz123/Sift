# Security Policy

sift is a security tool, and it holds security data — alert contents, source
IPs, usernames, file hashes. We take reports about sift itself seriously.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.7.x   | ✅ |
| < 1.7   | ❌ — please upgrade |

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Report privately via GitHub's [private vulnerability reporting](https://github.com/saiz123/Sift/security/advisories/new)
on the repository. You can expect an acknowledgement within 72 hours and a
fix or mitigation plan within 14 days for confirmed issues.

Please include:

- The version / commit you tested against
- Reproduction steps or a proof of concept
- The impact as you understand it (what an attacker gains)

## Deployment hardening checklist

sift is designed for a trusted network segment. Before exposing it beyond
localhost:

- **Create a user account** (`python cli.py init-user`) — authentication is
  enforced the moment the first account exists.
- **Set a webhook token** (`SIFT_WEBHOOK_TOKEN`) so only your SIEM can post
  alerts.
- **Put TLS in front** (nginx/Caddy reverse proxy). Session cookies are sent
  with the `Secure` attribute by default (`SIFT_COOKIE_SECURE=1`).
- **Pin the session secret** (`SIFT_SESSION_SECRET`) so restarts don't log
  everyone out — and so it isn't regenerated in a predictable environment.
- **Never set `SIFT_DEV_NO_AUTH=1` in production.** It exists for local demos
  only.
- Consider `SIFT_REDACT_RAW=1` and a raw-JSON retention window
  (`SIFT_RAW_RETENTION_DAYS`) if your alerts can contain secrets.
- **Only install plugins you have read and trust** — a plugin is arbitrary
  Python running with sift's privileges. Set `ENABLE_PLUGINS = False` in
  `config.py` if you don't use them.

## Scope notes

- Passwords are hashed with PBKDF2-HMAC-SHA256 (260,000 iterations, per-user
  salt). Sessions are random 256-bit tokens stored server-side with a TTL.
- All POST forms carry CSRF tokens; webhook routes are rate-limited per
  source IP.
- sift runs on the Python standard library only — there is no third-party
  dependency chain to audit.
