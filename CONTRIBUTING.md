# Contributing

Thanks for helping. This page covers the local setup, the checks a change must pass and the conventions in use.
Security problems are not reported here: see [SECURITY.md](SECURITY.md).

## Setup

Requires Node.js 26 (`.nvmrc`) and Docker.

```bash
npm install                                     # also installs the git hooks (husky)
cp .env.example .env
docker compose -f docker-compose.dev.yml up -d  # PostgreSQL
npm run db:migrate
npm run dev                                     # web app on http://localhost:3000
npm run dev:worker                              # background jobs
```

Install the editor extensions recommended in `.vscode/extensions.json` (ESLint, Prettier, Tailwind CSS) and turn on
format on save.

## Checks

| Command | What it does |
| --- | --- |
| `npm run ci` | Everything below except e2e, integration and infra lint. Run it before pushing (the pre-push hook does). |
| `npm run format` / `format:check` | Prettier (120 columns, Tailwind classes sorted). Markdown is left to markdownlint. |
| `npm run lint` | ESLint, zero warnings: Next rules, type-aware TypeScript rules, Vitest and Playwright rules. |
| `npm run lint:md` | markdownlint. |
| `npm run typecheck` | `tsc` in strict mode. |
| `npm run knip` | Unused files, exports, types and dependencies. Dead code fails the build. |
| `npm run test` / `test:coverage` | Vitest (PGlite, no Docker). Coverage thresholds are in `vitest.config.mts`. |
| `npm run test:e2e` | Playwright against a production build (see `playwright.config.ts`). Needs `E2E_DATABASE_URL`. |
| `npm run test:integration` | LDAP and SMTP against real services (`npm run test:integration:up` first). |
| `npm run lint:infra` | hadolint (Dockerfile) and actionlint (workflows), through Docker. |

GitHub Actions run all of them, plus CodeQL (`.github/workflows/codeql.yml`) and the dependency review, on every pull
request. Keep GitHub's CodeQL "default setup" disabled in the repository settings: it cannot coexist with the workflow.

The `pre-commit` hook formats and lints staged files (lint-staged), `commit-msg` checks the message and `pre-push` runs
`npm run ci`.

## Conventions

- **Commits**: [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `chore(deps):`…),
  checked by commitlint. Versions and the changelog are produced by semantic-release from them, so the type matters:
  `feat` is a minor release, `fix` a patch, `!` or `BREAKING CHANGE:` a major.
- **Code**: TypeScript strict, functional style, React Server Components by default (`"use client"` only where
  interactivity needs it). Validate external input with Zod. UI built with Tailwind CSS and the shadcn/ui components of
  `src/components/ui` (Base UI).
- **Texts**: every user-facing string goes through next-intl, in both `src/i18n/messages/fr.json` and `en.json`.
- **Database**: change `src/lib/db/schema`, then `npm run db:generate` to create the migration. Never edit a migration
  that has been released.
- **Tests**: a behaviour change comes with its unit test; a user journey change updates the e2e suite.
- **No dead code**: remove what is no longer used rather than keeping it "for later"; knip enforces it.

## Pull requests

Keep them focused. Fill in the template, make sure `npm run ci` passes and describe how you checked the change
(screenshots for UI changes).
