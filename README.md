# CyberScan
# CyberScan

Production-oriented monorepo for authorized, passive cybersecurity reconnaissance.

## Monorepo structure

```text
apps/
  api/                 Fastify API, BullMQ workers, SSE, Prisma
    prisma/schema.prisma
    src/scope.ts       Scope/CIDR and SSRF guardrails
    src/recon.ts       Passive DNS/TLS/header/CT checks
    src/report.ts      Findings and remediation report generator
    src/server.ts      API, SSE, OpenAPI, webhooks
  web/                 Next.js App Router security console
packages/
  shared/              Zod schemas and shared strict TypeScript types
```

## Run locally (Windows / PowerShell)

Install Node.js 20+ (Docker Desktop is optional). From the repository root:

```powershell
Copy-Item .env.example .env
npm install
npm run dev
```

Wait for Next.js to print `Ready` (the first start may take about a minute), then open `http://localhost:3000`. The root `npm run dev` command builds the shared package and starts both API and web app concurrently. Keep that terminal open; press `Ctrl+C` there to stop both services.

You do not need PostgreSQL or Redis to start this starter locally. Currently, projects, scans, and credits are stored in process memory; data resets when the API restarts. Although the Prisma schema and optional Redis worker path are present, database persistence and durable job processing are not yet wired into the API. To start the optional local services for later development, run `docker compose up -d`.

## Services

- Web console: `http://localhost:3000`
- API: `http://localhost:4000`
- Swagger/OpenAPI docs: `http://localhost:4000/docs`
- OpenAPI JSON: `http://localhost:4000/openapi.json`

## Environment variables

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL Prisma connection |
| `REDIS_URL` | BullMQ/SSE Redis connection |
| `API_PORT` | API listener port |
| `WEB_ORIGIN` | Allowed frontend origin |
| `JWT_SECRET` | Future session signing secret |
| `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` | Verified Stripe billing |
| `PAYSTACK_SECRET_KEY` / `PAYSTACK_WEBHOOK_SECRET` | Verified Paystack billing |

## Deploying on Vercel

The repository-root `vercel.json` declares two services: `api` (`apps/api`, Fastify) and `web` (`apps/web`, Next.js). The only public rewrite routes to `web`; `api` remains internal. There are no service bindings because the current web-to-API requests originate in browser code, not server-side service code. In production, the dashboard and scan stream show an unavailable status rather than calling `localhost` or an unprotected API. Do not set `NEXT_PUBLIC_API_URL` in Vercel until authenticated API routing is implemented.

Test Vercel Services locally from the repository root with `vercel dev --local` (requires the Vercel CLI). Local `npm run dev` continues to use `NEXT_PUBLIC_API_URL=http://localhost:4000`.

The BullMQ worker is not deployed as a Vercel function; Vercel functions do not provide a durable queue-consumer process. The Vercel API function does not start the inline worker. A separate persistent Node.js worker and managed Redis are the intended placement, but scan/job state is currently in memory and is not shared with a separate worker. Wire the API to PostgreSQL and add authentication before exposing scan creation or enabling a production worker.

## Safety model

Every scan requires a project scope, explicit authorization confirmation, DNS resolution checks, and in-scope validation. Private, loopback, link-local, metadata, and RFC1918 targets are blocked. Deep scans require project DNS verification. The engine performs read-only DNS, TLS, header, and certificate-transparency requests and never sends exploit traffic.