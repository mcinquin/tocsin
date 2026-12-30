# Security

## Reporting a vulnerability

Do not open a public issue for a security problem. Use [GitHub private vulnerability reporting](https://github.com/mcinquin/tocsin/security/advisories/new).

## Deployment best practices

- Set `BETTER_AUTH_SECRET` to a strong value (`openssl rand -hex 32`, 32 characters minimum). The app refuses to start in production with the development default.
- Never commit `.env`. Keep `POSTGRES_PASSWORD`, `NVD_API_KEY`, `GITHUB_TOKEN`, `LDAP_BIND_PASSWORD` and `SMTP_PASSWORD` out of the repository.
- Expose the web container only behind an HTTPS reverse proxy (`docker-compose.yml` binds port 3000 to `127.0.0.1`).
- The PostgreSQL container is not published on the host network in `docker-compose.yml`.
- Use `ldaps://` (or StartTLS) for LDAP and keep `LDAP_TLS_REJECT_UNAUTHORIZED=true`.
- `GITHUB_TOKEN` needs **no scope**: it is only used for the public advisories API rate limit.
- Back up the PostgreSQL volume regularly (`pg_dump`).

## Access model

- There is no public sign-up. Local accounts are created through single-use, expiring invitations; LDAP users are created at their first successful LDAP sign-in when they belong to at least one mapped group.
- Vulnerability data is public information and visible to every signed-in user.
- Projects, components, triage decisions and notifications are visible only to members of the owning team. Access is checked server-side on every request and server action.
- LDAP group membership is re-synchronised at every LDAP sign-in; LDAP sessions are short-lived (`LDAP_SESSION_HOURS`, 8 h by default).
