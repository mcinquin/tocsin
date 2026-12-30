# Deployment

This guide covers a production install with the provided `docker-compose.yml`: one PostgreSQL
database, a one-shot migration container, the Next.js web app and the background worker, behind
a TLS reverse proxy.

## Requirements

- Docker Engine with the Compose plugin (`docker compose`).
- About 2 CPU cores and 4 GB RAM. The first backfills are the heaviest phase.
- Disk, in `DATA_DIR` (default `./data`): allow 20 GB for PostgreSQL (`postgres/`) and about 2 GB of
  scratch space for the worker (`worker-tmp/`: CVE List V5 baseline and OSV dumps).
- Outbound HTTPS from the worker to `services.nvd.nist.gov`, `api.github.com`, `github.com` and
  `*.githubusercontent.com` (CVE List V5 release downloads), `www.cisa.gov`, `epss.empiricalsecurity.com`,
  `osv-vulnerabilities.storage.googleapis.com` and `api.osv.dev`.
- A reverse proxy that terminates TLS (Caddy or nginx examples below). The compose file publishes
  the web app on `127.0.0.1:3000` only (`WEB_PORT` changes the host port).

## Services

| Service     | Role                                                                                                           |
| ----------- | -------------------------------------------------------------------------------------------------------------- |
| `data-init` | Runs once as root: creates `DATA_DIR/postgres` and `DATA_DIR/worker-tmp` and gives them to uid 70 and 1111.    |
| `db`        | PostgreSQL 17 running as uid 70, data files in `DATA_DIR/postgres`. Not published on the host.                 |
| `migrate`   | Runs `node dist/migrate.mjs` once and exits. `web` and `worker` start only after it completes successfully.    |
| `web`       | Next.js server on port 3000, bound to `127.0.0.1:${WEB_PORT}` (default 3000). Health check: `GET /api/health`. |
| `worker`    | pg-boss worker: scheduled syncs, backfills, matching, notifications, e-mails, retention. Run exactly one.      |

Every service except `db` uses the tocsin image `ghcr.io/mcinquin/tocsin:latest`. Compose never
builds it: `docker compose pull` fetches it, or `docker build -t ghcr.io/mcinquin/tocsin:latest .`
builds it from the `Dockerfile`. `migrate`, `web` and `worker` read `.env`. Every container runs
without Linux capabilities (only `CHOWN` and `FOWNER` for `data-init`) and with
`no-new-privileges`, and its logs rotate at 5 × 10 MB. Compose overrides `DATABASE_URL` so it
points at the `db` service,
and passes `POSTGRES_PASSWORD` to the app as `PGPASSWORD`.

## Configuration

Copy `.env.example` to `.env` next to `docker-compose.yml` and fill it in. Empty values count as
unset, so defaults apply.

### Database

| Variable            | Purpose                                                                                                                                                              |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POSTGRES_PASSWORD` | Required by compose. Password of the PostgreSQL role. Any character works: compose hands it to the app as `PGPASSWORD`, never inside a URL.                          |
| `POSTGRES_USER`     | PostgreSQL role (default `tocsin`).                                                                                                                                  |
| `DATA_DIR`          | Host folder of the persistent data (default `./data`, relative to `docker-compose.yml`): `postgres/` for the database, `worker-tmp/` for the worker's scratch space. |
| `POSTGRES_DB`       | Database name (default `tocsin`).                                                                                                                                    |
| `DATABASE_URL`      | Connection string. Ignored with the provided compose file, which builds it from the values above. Needed for a non-compose setup.                                    |

PostgreSQL creates the role, its password and the database only when the data folder is empty. Changing these values afterwards does not change an existing database: run
`ALTER ROLE ... PASSWORD` in the `db` container first, then update `.env`.

### Authentication

| Variable                  | Purpose                                                                                                                                                                                        |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BETTER_AUTH_SECRET`      | Signs sessions and cookies. Required in production (startup fails while it still has the development default), at least 32 characters: `openssl rand -hex 32`. Changing it signs everyone out. |
| `BETTER_AUTH_URL`         | Public URL as seen by browsers, for example `https://tocsin.example.org`. Used for links in e-mails, allowed origins and the `Secure` cookie flag (set when the URL starts with `https://`).   |
| `ADMIN_EMAIL`             | First global administrator, created by the worker at startup when no admin exists yet.                                                                                                         |
| `ADMIN_PASSWORD`          | Password of that administrator (12 to 256 characters). You can remove both values from `.env` once the account exists.                                                                         |
| `TRUSTED_PROXY_IP_HEADER` | Header the reverse proxy sets to the client IP. See [Client IP and rate limiting](#client-ip-and-rate-limiting).                                                                               |
| `TRUSTED_PROXIES`         | Comma-separated IPs or CIDR ranges of proxies that append to `X-Forwarded-For`. See the same section.                                                                                          |

### Sources

| Variable                 | Purpose                                                                                                                                                                             |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NVD_API_KEY`            | NVD API key. Without it the NVD allows 5 requests per 30 s, and the worker spaces its requests by 6.5 s. With it the limit is 50 requests per 30 s, and the spacing drops to 0.7 s. |
| `GITHUB_TOKEN`           | GitHub token for the advisories API: 5,000 requests per hour instead of 60. Strongly recommended, otherwise the GHSA backfill takes days.                                           |
| `SYNC_HISTORY_YEARS`     | Years of history the first sync fetches from NVD, GitHub Advisories and CVE List V5 (default 0: everything since 1999). A smaller value shortens the first sync.                    |
| `SYNC_DISABLED`          | `true`: the worker neither schedules nor runs source syncs (offline instance, tests). Matching, notifications and e-mails still run.                                                |

#### Getting the keys

- **`GITHUB_TOKEN`**: on GitHub, go to _Settings → Developer settings → Personal access tokens →
  Fine-grained tokens → Generate new token_. Set _Repository access_ to _Public repositories
  (read-only)_ and do not add any permission. The global advisory database only needs an
  authenticated request. A classic token without any scope also works.
- **`NVD_API_KEY`**: request one at <https://nvd.nist.gov/developers/request-an-api-key>. The key
  is e-mailed to you and must be activated through the link in that e-mail.
- **`BETTER_AUTH_SECRET`**: `openssl rand -hex 32`.

### E-mail (optional)

E-mail is enabled when `SMTP_HOST` is set. Without it, in-app notifications still work and
messages wait in the outbox. Invitation links are shown once, when you create the invitation
under _Administration → Invitations_, so you can pass them on yourself.

| Variable        | Purpose                                                                              |
| --------------- | ------------------------------------------------------------------------------------ |
| `SMTP_HOST`     | SMTP server. Enables e-mail when set.                                                |
| `SMTP_PORT`     | Port (default 587).                                                                  |
| `SMTP_SECURE`   | `true` for implicit TLS (usually port 465). Otherwise STARTTLS is used when offered. |
| `SMTP_USER`     | Login, if the server requires authentication.                                        |
| `SMTP_PASSWORD` | Password for `SMTP_USER`.                                                            |
| `SMTP_FROM`     | Sender, for example `tocsin <tocsin@example.org>`.                                   |

The worker sends the outbox every 2 minutes and retries failures after 1, 5 and 30 minutes, then
2 and 12 hours. A message is marked failed after 6 attempts.

### LDAP (optional)

See [LDAP](#ldap) for the variables.

### Data retention

The `maintenance.purge` job runs every day at 03:45 UTC. It deletes in batches of 5,000 rows.
Each period is in days, and `0` keeps the rows forever.

| Variable                            | Default | Deletes                                                                  |
| ----------------------------------- | ------- | ------------------------------------------------------------------------ |
| `RETENTION_SYNC_RUNS_DAYS`          | 90      | Sync run history (the latest run of each source and job is always kept). |
| `RETENTION_EPSS_HISTORY_DAYS`       | 400     | Daily EPSS history of matched CVEs.                                      |
| `RETENTION_READ_NOTIFICATIONS_DAYS` | 180     | Read in-app notifications (unread ones are kept).                        |
| `RETENTION_EMAIL_OUTBOX_DAYS`       | 30      | Sent and failed e-mails (pending ones are kept).                         |
| `RETENTION_AUDIT_LOG_DAYS`          | 365     | Audit log entries.                                                       |

pg-boss cleans up its own job table: finished jobs are deleted after 7 days.

### Other

| Variable         | Purpose                                                                                                                                                                                           |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DEFAULT_LOCALE` | `en` (default) or `fr`. Language of the interface and of the e-mails for users who never picked one; the browser language comes first in the interface. Invitation e-mails always use this value. |
| `LOG_LEVEL`      | `fatal`, `error`, `warn`, `info` (default), `debug`, `trace`.                                                                                                                                     |
| `WEB_PORT`       | Host port compose publishes the web app on, bound to `127.0.0.1` (default 3000). Change it when another service already uses 3000, and point the reverse proxy at it. The container keeps 3000.   |

### Language

The interface is available in English and French. The language is chosen in this order: the choice
made with the language button (stored in a cookie and on the account), the browser language, then
`DEFAULT_LOCALE`. Notification, digest and late-source e-mails use the recipient's saved choice,
else `DEFAULT_LOCALE`. Personal spaces ("Ada’s space" / "Espace de Ada") and the administrator
created at first start, while it keeps its default name, are worded in the reader's language too.
CSV and JSON exports keep the same column names in every language, so scripts that read them do
not depend on it.

`NODE_ENV`, `PORT`, `HOSTNAME`, `MIGRATIONS_DIR` and `TOCSIN_ROLE` are set by the image or the
compose file. Do not change them.

## First start

```bash
git clone https://github.com/mcinquin/tocsin.git && cd tocsin
cp .env.example .env
# edit .env: POSTGRES_PASSWORD, BETTER_AUTH_SECRET, BETTER_AUTH_URL, ADMIN_EMAIL, ADMIN_PASSWORD,
# NVD_API_KEY, GITHUB_TOKEN (and SMTP / LDAP if needed)
docker compose up -d          # pulls ghcr.io/mcinquin/tocsin:latest
# or build the image locally first: docker build -t ghcr.io/mcinquin/tocsin:latest .
docker compose ps
docker compose logs -f worker
```

Compose starts `db` and waits for it to be healthy. Then it runs `migrate`, and starts `web` and
`worker` once the migration has succeeded. The worker creates the first administrator from
`ADMIN_EMAIL` and `ADMIN_PASSWORD`, then queues the first sync of every source that never
succeeded. Look for `bootstrap admin check` and `tocsin worker started` in its logs.

Then configure the reverse proxy and sign in at `BETTER_AUTH_URL` with the admin account.

### What to expect on the first run

- The history loads on its own, newest first: each of NVD, GitHub Advisories and CVE List V5
  fetches the last 7 days, then 30 days, 90 days, one year, then year by year back to
  `SYNC_HISTORY_YEARS`, each at its own pace. Recent vulnerabilities are there within minutes;
  the whole history takes several hours with `NVD_API_KEY` and `GITHUB_TOKEN`, and much longer
  without them. CVE List V5 takes its last 30 days from the daily deltas, then reads its full
  archive (~700 MB) once. CISA KEV and EPSS take minutes.
- _Administration → Synchronisation_ (`/admin/sync`) shows each source's status, last success
  and first-sync progress. You can also re-run jobs from there.
- The catalogue is usable while backfills run. Matches for your components appear as data
  arrives, and component matching is re-run as new advisories are merged.
- OSV only syncs the distribution releases declared as operating-system components, so it stays
  idle until you add one.
- A source is shown as **En retard** (late) when its last success is older than its threshold:
  NVD 2 h, GHSA and CVE List V5 3 h, KEV 6 h, OSV 18 h, EPSS 48 h. Sources that never succeeded
  and sources with a running backfill are not flagged. An hourly job alerts global admins once per
  incident: a warning on the dashboard and the sync page, plus an e-mail when SMTP is configured.

## Reverse proxy

The app must be served over HTTPS at exactly `BETTER_AUTH_URL`. The proxy must pass the original
`Host` header (Server Actions compare it with the browser's `Origin`) and set the client IP
header described below.

The app sends its own `Content-Security-Policy`, with a new script nonce on every page. Do not add
one in the proxy: browsers enforce every policy they receive, and a second one without the nonce
blocks the app's scripts.

### Caddy

```caddyfile
tocsin.example.org {
    encode zstd gzip
    reverse_proxy 127.0.0.1:3000
}
```

Caddy obtains the certificate itself and passes `Host`. It sets `X-Forwarded-For` to the client
address, replacing any value sent by an untrusted client, and sets `X-Forwarded-Proto`. Leave
`TRUSTED_PROXY_IP_HEADER` and `TRUSTED_PROXIES` unset.

### nginx

```nginx
server {
    listen 80;
    server_name tocsin.example.org;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name tocsin.example.org;

    ssl_certificate     /etc/letsencrypt/live/tocsin.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/tocsin.example.org/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        # Overwrite, do not append ($proxy_add_x_forwarded_for keeps the client's value).
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
        proxy_read_timeout 120s;
    }
}
```

With this configuration set `TRUSTED_PROXY_IP_HEADER=x-real-ip`. Leaving it unset also works,
because `X-Forwarded-For` holds a single address.

If the proxy runs in a container on the compose network instead of on the host, point it at
`web:3000`.

### Client IP and rate limiting

Sign-in endpoints (`/api/auth/sign-in/email`, `/api/auth/sign-in/ldap`) and password changes
allow 5 attempts per minute per client IP. Sessions also record that IP (shown on the account
page). Next.js does not expose the TCP peer address to the app directly. It only copies it into
`X-Forwarded-For` when the request has none, so the client IP always comes from a header:

| Setting                                        | Client IP                                                                                                                                                                                                                         |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Nothing set (default)                          | `X-Forwarded-For`, accepted only when it holds **one** address: the proxy's overwritten value, or the TCP peer filled in by Next.js. A list such as `forged, client` is rejected. Such requests share a single rate-limit bucket. |
| `TRUSTED_PROXY_IP_HEADER=x-real-ip`            | Only that header is read (nginx `X-Real-IP`, `CF-Connecting-IP` behind Cloudflare, …). Other headers are ignored.                                                                                                                 |
| `TRUSTED_PROXIES=172.18.0.1` (or a CIDR range) | Multi-value `X-Forwarded-For` lists are read right to left, skipping the listed proxies. Use it when a proxy appends (`$proxy_add_x_forwarded_for`) or when there are several proxy hops.                                         |

Each mode trusts what the proxy sends, so the app must not be reachable without going through the
proxy. Keep the `127.0.0.1` binding, and never publish the web port on a public interface. A
client that can reach the app directly can forge these headers and get a fresh rate-limit bucket
for every request.

## Upgrading

```bash
cd tocsin
scripts/backup.sh                 # recommended before every upgrade
git pull                          # docker-compose.yml, scripts, docs
docker compose pull               # or: docker build -t ghcr.io/mcinquin/tocsin:latest .
docker compose up -d
docker compose logs -f migrate worker
```

`migrate` runs again on every `docker compose up` and applies pending migrations before `web` and
`worker` restart. If it fails, `web` and `worker` stay on hold. Check `docker compose logs migrate`.
Read the release notes for changes to `.env`.
On start, the worker re-matches every component that has not been matched yet, including those
whose matches a migration has reset. A distribution release brings tens of thousands of matches,
so this first pass can take a few minutes.

### Moving from the Docker volumes

Earlier versions kept the database in a Docker volume named `tocsin_pgdata`. To move it into the
data folder, stop the stack, copy the files with their owner, then start again:

```bash
docker compose down
mkdir -p data/postgres            # or $DATA_DIR/postgres
docker run --rm -v tocsin_pgdata:/from -v "$PWD/data/postgres":/to alpine cp -a /from/. /to/
docker compose up -d
```

Once the app shows your data, delete the old volumes with
`docker volume rm tocsin_pgdata tocsin_worker-tmp`. The second one only held scratch files.

## Backup and restore

`scripts/backup.sh` dumps the database with `pg_dump --format=custom` through
`docker compose exec -T db`. It writes the dump to `backups/tocsin-YYYYmmddTHHMMSSZ.dump`, checks
it with `pg_restore --list`, and deletes dumps older than the retention period:

```bash
scripts/backup.sh
BACKUP_DIR=/srv/backups/tocsin BACKUP_RETENTION_DAYS=30 scripts/backup.sh
```

| Variable                        | Default             | Purpose                                            |
| ------------------------------- | ------------------- | -------------------------------------------------- |
| `BACKUP_DIR`                    | `<repo>/backups`    | Target directory (created with mode 700).          |
| `BACKUP_RETENTION_DAYS`         | `14`                | Delete older dumps after a success; `0` keeps all. |
| `DB_SERVICE`                    | `db`                | Compose service running PostgreSQL.                |
| `POSTGRES_USER` / `POSTGRES_DB` | from the container  | Database role and name; read from `db` if unset.   |

Exit codes: `0` success, `1` usage or configuration error, `2` database service not running,
`3` `pg_dump` failed, `4` the dump could not be read back. A failed run leaves no partial file.

The dump contains everything, including account data and the pg-boss queues. Store it like a
secret and copy it off the host.

Schedule it from the host crontab, for example every night at 02:15:

```cron
15 2 * * * cd /opt/tocsin && scripts/backup.sh >> /var/log/tocsin-backup.log 2>&1
```

To restore a dump:

```bash
scripts/restore.sh backups/tocsin-20260101T021500Z.dump
```

The script checks the archive and asks you to type `restore`; pass `--yes` to skip the prompt.
Then it stops `web` and `worker`, drops and recreates the database, and runs `pg_restore`. It
runs the `migrate` service, which brings an older dump up to the current schema, and starts `web`
and `worker` again. If a step fails, `web` and `worker` stay stopped and the script exits non-zero
(`3` invalid dump, `4` restore failed, `5` migration or restart failed).

The database files live in `DATA_DIR/postgres` (default `./data/postgres`). `docker compose down`,
even with `-v`, leaves them in place; deleting that folder deletes the database. Copying the folder
is only a valid backup while `db` is stopped: prefer `scripts/backup.sh` on a running install.

## LDAP

LDAP sign-in is enabled when `LDAP_URL` and `LDAP_USER_BASE_DN` are set. The login page then shows
an LDAP tab next to local accounts.

| Variable                       | Purpose                                                                                                                           |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `LDAP_URL`                     | `ldaps://ldap.example.org:636` (recommended) or `ldap://…`.                                                                       |
| `LDAP_BIND_DN`                 | Service account used to search for users (anonymous bind when empty).                                                             |
| `LDAP_BIND_PASSWORD`           | Its password.                                                                                                                     |
| `LDAP_USER_BASE_DN`            | Where users are searched, for example `ou=people,dc=example,dc=org`.                                                              |
| `LDAP_USER_FILTER`             | User search filter. `{{username}}` is RFC 4515-escaped. The default matches `uid`, `sAMAccountName` or `mail`.                    |
| `LDAP_GROUP_BASE_DN`           | Where groups are searched (unused with `LDAP_USE_MEMBER_OF=true`).                                                                |
| `LDAP_GROUP_FILTER`            | Group search filter with `{{dn}}` and `{{username}}`. The default covers `member`, `uniqueMember` and `memberUid`.                |
| `LDAP_USE_MEMBER_OF`           | `true`: read groups from the user's `memberOf` attribute (Active Directory, OpenLDAP `memberof` overlay).                         |
| `LDAP_TLS_REJECT_UNAUTHORIZED` | `false` disables certificate verification for `ldaps://`. Prefer trusting your CA with `LDAP_TLS_CA_FILE`.                        |
| `LDAP_TLS_CA_FILE`             | Path, inside the `web` container, of a PEM file with your private CA. It is added to the system store for `ldaps://` connections. |
| `LDAP_TIMEOUT_SECONDS`         | Per-operation timeout (1–60, default 10). A hung directory blocks a sign-in for at most this long.                                |
| `LDAP_SESSION_HOURS`           | Length of an LDAP session (1 to 168, default 8). It is not extended by activity.                                                  |

The sign-in flow is: service bind, user search (exactly one match), bind as that user with the
given password, then group lookup. On the first sign-in the user is created with a personal team.

**Group → team mapping**: under _Administration → LDAP_ (`/admin/ldap`), map a group (full DN or
`cn`, compared case-insensitively) to a team and a role (`owner`, `admin`, `member`, `viewer`).
Mappings are applied at every LDAP sign-in. LDAP-sourced memberships are added, updated or
removed to match the directory, and memberships added by hand are left alone. If several groups
map to the same team, the highest role wins. A user whose groups match no mapping cannot sign in.
The same page has a connection test. Global administrator rights are not granted through LDAP.

## Troubleshooting

### Logs and worker health

```bash
docker compose ps                      # web shows (healthy); migrate should be "exited (0)"
docker compose logs -f --tail=200 worker
docker compose logs --tail=200 web
LOG_LEVEL=debug docker compose up -d worker   # after setting LOG_LEVEL=debug in .env
```

The worker has no HTTP health check. It is healthy when it logs `tocsin worker started` and the
sources' _Dernier succès_ keeps moving on `/admin/sync`. Its jobs are stored in PostgreSQL:

```bash
docker compose exec db psql -U tocsin -d tocsin -c \
  "select name, state, count(*) from pgboss.job group by 1, 2 order by 1, 2"
```

Here and below, replace `-U tocsin -d tocsin` if you changed `POSTGRES_USER` or `POSTGRES_DB`.

Run exactly one worker. Several workers would split the source rate limits and race on cursors.

### Sign-in fails or loops back to the login page

- `BETTER_AUTH_URL` must match the URL in the browser exactly (scheme, host, port). A mismatch
  makes the origin check reject sign-in requests (403).
- Over plain HTTP with an `https://` `BETTER_AUTH_URL`, the browser drops the `Secure` cookies.
- "Trop de tentatives" for everyone: the client IP cannot be determined, so all requests share one
  bucket. Check the proxy headers ([Client IP](#client-ip-and-rate-limiting)). The web logs show a
  Better Auth warning about a missing client IP.

### NVD: rate limits and 403

The NVD answers `403` when the rate limit is exceeded. The worker retries it 5 times with backoff,
spacing requests by 6.5 s without a key and 0.7 s with one. Repeated 403s in the worker logs mean
the key is missing, not activated or mistyped, or that another client shares the same egress IP.
The NVD is also slow at times (timeouts, 503). A failed incremental run catches up on the next run
every 15 minutes, because the cursor only advances on success.

### OSV: 403 or empty sync

The OSV sync downloads from the public `osv-vulnerabilities.storage.googleapis.com` bucket. That
bucket answers `403` rather than `404` for some missing objects, and corporate proxies often block
`storage.googleapis.com`. Check from the worker container:

```bash
docker compose exec worker node -e \
  "fetch('https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt').then(r => console.log(r.status))"
```

`200` means the bucket is reachable. A distribution that OSV does not publish is skipped with an
`Ecosystem not published by OSV` warning. Check the name of your operating-system
components (`Debian:12`, `Alpine:v3.20`, …).

### GHSA

Without `GITHUB_TOKEN`, GitHub allows 60 requests per hour. The worker waits for the rate limit to
reset (up to 2 minutes) and otherwise reschedules the job. Set the token.

### Disk space

The CVE List V5 baseline and OSV dumps are extracted under `/tmp`, that is `DATA_DIR/worker-tmp`.
Make sure about 2 GB are free. Check database size with:

```bash
docker compose exec db psql -U tocsin -d tocsin -c "select pg_size_pretty(pg_database_size('tocsin'))"
```
