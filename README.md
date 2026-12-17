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

The Next.js app has a Vercel configuration at `apps/web/vercel.json`. Create a Vercel project from this repository and set its **Root Directory** to `apps/web`. Keep the default Next.js build settings. Add `NEXT_PUBLIC_API_URL` in the Vercel project environment variables as the HTTPS origin of the deployed API; do not leave it pointed at `localhost`.

Vercel hosts the frontend only: this repository's Fastify listener and long-running BullMQ worker are not Vercel serverless functions. Deploy the API and worker to a persistent Node.js/container host, and provide managed PostgreSQL and Redis there. The current API is an in-memory starter and must be wired to Prisma/PostgreSQL before production deployment; do not treat a successful Vercel frontend build as a production-ready backend.

## Safety model

Every scan requires a project scope, explicit authorization confirmation, DNS resolution checks, and in-scope validation. Private, loopback, link-local, metadata, and RFC1918 targets are blocked. Deep scans require project DNS verification. The engine performs read-only DNS, TLS, header, and certificate-transparency requests and never sends exploit traffic.