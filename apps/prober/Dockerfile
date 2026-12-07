# syntax=docker/dockerfile:1.7
# The synthetic prober. Build from the repository root:
#   docker build -f apps/prober/Dockerfile -t ghcr.io/<owner>/authscope-prober:dev .
#
# No build step: Node 24 strips the TypeScript types as it loads the source.
# Type stripping refuses files under node_modules, so the engine stays a
# workspace link into /repo/packages rather than a copy (no `pnpm deploy`).

ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS deps
WORKDIR /repo
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/prober/package.json apps/prober/
COPY packages/engine/package.json packages/engine/
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile --prod --filter "@authscope/prober..."

FROM ${NODE_IMAGE} AS runtime
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && addgroup -S -g 10001 prober && adduser -S -D -H -u 10001 -G prober prober
WORKDIR /repo
ENV NODE_ENV=production
COPY --from=deps /repo ./
COPY packages/engine/package.json packages/engine/
COPY packages/engine/src packages/engine/src
COPY apps/prober/src apps/prober/src
USER 10001:10001
WORKDIR /repo/apps/prober
CMD ["node", "src/main.ts"]
