# syntax=docker/dockerfile:1.7

# ── Dependencies ──────────────────────────────────────────────────────────────
FROM node:26.15-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
  HUSKY=0 npm ci --prefer-offline --no-audit \
  && rm -rf node_modules/sharp node_modules/@img

# ── Build (Next standalone + worker bundle) ───────────────────────────────────
FROM deps AS builder
ENV NEXT_TELEMETRY_DISABLED=1
COPY . .
RUN --mount=type=cache,target=/app/.next/cache npm run build \
  && npm prune --omit=dev

# ── Runtime (web, worker and migrate share one image) ─────────────────────────
FROM node:26.15-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    MIGRATIONS_DIR=/app/drizzle

RUN addgroup --system --gid 1111 tocsin \
 && adduser --system --uid 1111 --ingroup tocsin tocsin

# Next standalone server (includes its traced node_modules).
COPY --from=builder --chown=tocsin:tocsin /app/.next/standalone ./
COPY --from=builder --chown=tocsin:tocsin /app/.next/static ./.next/static
# Worker + migrations: bundled code with external production dependencies.
COPY --from=builder --chown=tocsin:tocsin /app/dist ./dist
COPY --from=builder --chown=tocsin:tocsin /app/drizzle ./drizzle
COPY --from=builder --chown=tocsin:tocsin /app/node_modules ./node_modules

RUN rm -rf /usr/local/bin/corepack /usr/local/bin/npm /usr/local/bin/npx \
  /usr/local/lib/node_modules/corepack /usr/local/lib/node_modules/npm

USER tocsin
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "if(process.argv[1]!=='web')process.exit(0);fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" "${TOCSIN_ROLE:-web}"

CMD ["node", "server.js"]
