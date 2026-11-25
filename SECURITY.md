# Security policy

Please **don't open public issues for vulnerabilities**. Report them privately through GitHub's
**"Report a vulnerability"** button (Security → Advisories) on this repository.

Include the affected version or commit, steps to reproduce, and the impact. We'll acknowledge reports as
soon as possible and coordinate a fix and disclosure with you.

## Hardening checklist for operators

- Keep `.env` private (mode 600) and back up `TRC_SECRET_KEY` in a password manager.
- Expose only ports 80 and 443 (plus SSH, key-only). Never publish rttys ports or the portal's `/hooks` path.
- Enforce MFA for every admin and support user (it's mandatory by default).
- Update regularly: `git pull && docker compose -f docker-compose.prod.yml up -d --build`.
- Review the audit log (Audit menu) for unexpected console, GUI or password activity.
