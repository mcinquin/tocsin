# tocsin

![tocsin logo](public/brand/tocsin-logo.svg)

Self-hosted vulnerability aggregator (NVD, GHSA, CISA KEV, EPSS) that tracks the packages, products and operating systems you actually use.

> Work in progress: the MVP is being built.

## Screenshots

**Dashboard**: what to triage first in your projects, urgent and exploited vulnerabilities, trends.

![Dashboard of the user's components: vulnerabilities to triage, P1/P2 and KEV counters, look-at-first list](docs/screenshots/dashboard.webp)

**Explorer**: full-text search over the whole catalogue, quick filters, priority stripes, affected products.

![Explorer: search bar, quick filters and the vulnerability table sorted by publication date](docs/screenshots/explorer.webp)

**Vulnerability panel**: why it is urgent, exploitation (KEV, EPSS), your affected components and their triage.

![Side panel of CVE-2021-44228: key facts, EPSS, affected components and triage form](docs/screenshots/vulnerability.webp)

**Project**: risk summary and the vulnerabilities of its components, most urgent first.

![Project page: P1, P2, KEV and untriaged counters above the project's vulnerability table](docs/screenshots/project.webp)

<details>
<summary>Dark mode</summary>

![Dashboard in dark mode](docs/screenshots/dashboard-dark.webp)

</details>

The screenshots use the fictional catalogue of the end-to-end tests (`e2e/fixtures`).

## Data flow

```mermaid
flowchart LR
    NVD["NVD API 2.0<br/>CVE · CVSS · CPE · CWE"] --> Sync
    CVE5["CVE List V5<br/>CNA data · CISA SSVC/CPE"] --> Sync
    KEV["CISA KEV<br/>known exploited"] --> Sync
    EPSS["FIRST EPSS<br/>30-day exploit probability"] --> Sync
    GHSA["GitHub Advisories<br/>reviewed · unreviewed · malware"] --> Sync
    OSV["OSV.dev<br/>distribution packages"] --> Sync
    Sync["Worker (pg-boss)<br/>incremental + backfill"] --> Alias["Alias merge<br/>CVE · GHSA · DEBIAN · USN · MAL"]
    Alias --> DB[("PostgreSQL")]
    DB --> Rules["Priority P1~P4<br/>component matching"]
    Comp["Teams · projects<br/>packages · products · OS releases"] --> Rules
    Rules --> UI["Next.js web app"]
    Rules --> Inbox["Inbox"]
    Rules --> Mail["E-mail (optional)"]
    Auth["Local accounts + LDAP"] --> UI
```

## Structure

```text
src/
  app/            Next.js routes (dashboard, explorer, teams, projects, inbox, admin)
  components/     UI components (shadcn/ui on Base UI)
  i18n/           interface languages (next-intl, English and French messages)
  lib/
    db/           Drizzle schema and client
    vuln/         ingestion contract, alias merge, priority
    matching/     component ↔ vulnerability matching (package, product, OS release)
    auth/         Better Auth (local accounts, LDAP, invitations)
  worker/
    sources/      nvd · cve5 · kev · epss · ghsa · osv connectors
    jobs/         job registry, merge, matching, notifications
drizzle/          SQL migrations
```

## Development

Requires Node.js 26 and Docker (for PostgreSQL).

```bash
npm install
cp .env.example .env
docker compose -f docker-compose.dev.yml up -d
npm run db:migrate
npm run dev          # web app on http://localhost:3000
npm run dev:worker   # background jobs
```

`npm test` runs without Docker (database tests use PGlite). `npm run ci` runs every quality check (format, lint, typecheck, unused code, tests with coverage). See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks and conventions.

## Deployment

```bash
cp .env.example .env   # set POSTGRES_PASSWORD, BETTER_AUTH_SECRET, BETTER_AUTH_URL, ADMIN_*, API keys
docker compose up -d   # db, migrate, web (127.0.0.1:3000, WEB_PORT), worker
```

Put a TLS reverse proxy in front of `web`. [docs/deployment.md](docs/deployment.md) covers every environment variable, API keys, reverse proxy (Caddy, nginx) and client IP, first-run backfills, upgrades, backups (`scripts/backup.sh`, `scripts/restore.sh`), LDAP and troubleshooting.

## License

[MPL-2.0](LICENSE)
