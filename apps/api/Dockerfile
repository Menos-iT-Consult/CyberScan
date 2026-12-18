FROM node:24.11.1-bookworm-slim AS build

WORKDIR /workspace
COPY package.json package-lock.json ./
COPY tsconfig.base.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY packages/core/package.json packages/core/package.json
COPY apps/api/prisma apps/api/prisma
RUN npm ci --workspace=@cyberscan/api --workspace=@cyberscan/shared --workspace=@cyberscan/core

COPY apps/api apps/api
COPY packages/shared packages/shared
COPY packages/core packages/core
RUN npm run build --workspace=@cyberscan/api

FROM node:24.11.1-bookworm-slim

ENV NODE_ENV=production
WORKDIR /workspace
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY packages/core/package.json packages/core/package.json
COPY apps/api/prisma apps/api/prisma
RUN npm ci --omit=dev --workspace=@cyberscan/api --workspace=@cyberscan/shared --workspace=@cyberscan/core

COPY --from=build /workspace/node_modules/.prisma ./node_modules/.prisma
COPY --from=build /workspace/apps/api/dist ./apps/api/dist
COPY --from=build /workspace/packages/shared/dist ./packages/shared/dist
COPY --from=build /workspace/packages/core/dist ./packages/core/dist
COPY --chown=node:node apps/api/prisma ./apps/api/prisma

USER node
EXPOSE 8790
CMD ["node", "apps/api/dist/worker.js"]
