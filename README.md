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

Deploy this as one Vercel project with the project **Root Directory** set to `apps/web` and the Next.js framework selected. The project config is `apps/web/vercel.json`. Its build runs the shared and API workspace builds before Next.js. The Next.js deployment includes a Fastify-backed API function at `/api/*`, so the frontend and API share one project and domain; this is one deployment, not one persistent Node.js process.

The deployed API function currently exposes only read-only health and documentation routes. All other API operations return `503` until authentication and durable storage are implemented. This gate is intentional: the API currently has no authentication and keeps state in process memory, which is not safe or reliable across Vercel serverless invocations. Do not enable scan operations by adding a public rewrite or setting an environment variable.

The BullMQ worker is not a Vercel function; Vercel functions do not provide a durable queue-consumer process. The API function also does not start the inline worker. Persistent scan/job state and a separate worker are still required before enabling asynchronous scans.

For local development, `npm run dev` continues to start the standalone API on port 4000 and Next.js on port 3000. You can also use `vercel dev` from the web project root to exercise the single-project routing locally.

## Safety model

Every scan requires a project scope, explicit authorization confirmation, DNS resolution checks, and in-scope validation. Private, loopback, link-local, metadata, and RFC1918 targets are blocked. Deep scans require project DNS verification. The engine performs read-only DNS, TLS, header, and certificate-transparency requests and never sends exploit traffic.