# syntax=docker/dockerfile:1.7
# The lab image. Build from the repository root:
#   docker build -f apps/lab/Dockerfile -t ghcr.io/<owner>/authscope-lab:dev .
#
# Three stages: install the workspace, build Next's standalone server, then copy
# only that server into a small runtime image that runs as uid 10001, with npm,
# corepack and yarn removed (the server needs node alone).

ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS deps
WORKDIR /repo
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/lab/package.json apps/lab/
COPY packages/engine/package.json packages/engine/
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile --filter "@authscope/lab..."

FROM deps AS build
COPY tsconfig.base.json ./
COPY packages/engine packages/engine
COPY apps/lab apps/lab
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm --filter @authscope/lab build

FROM ${NODE_IMAGE} AS runtime
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
      /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && addgroup -S -g 10001 lab && adduser -S -D -H -u 10001 -G lab lab
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
# The server's files stay root-owned and read-only to the app; only the cache is
# writable (an emptyDir in the cluster, since the root filesystem is read-only).
COPY --from=build /repo/apps/lab/.next/standalone ./
COPY --from=build /repo/apps/lab/.next/static ./apps/lab/.next/static
RUN mkdir -p apps/lab/.next/cache && chown 10001:10001 apps/lab/.next/cache
USER 10001:10001
EXPOSE 3000
CMD ["node", "apps/lab/server.js"]
