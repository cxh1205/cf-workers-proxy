# ==========================================
# Stage 1: Builder
# ==========================================
FROM node:24-alpine3.22 AS builder

ENV WRANGLER_SEND_METRICS=false

WORKDIR /app

RUN npm install --global pnpm@12

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY src ./src
COPY wrangler.jsonc ./
RUN pnpm exec wrangler deploy --dry-run --outdir dist --minify --name proxy

# 取出 wrangler 自身依赖的 workerd，版本与打包时使用的 wrangler 一致
RUN node -e 'const { createRequire } = require("module"); const path = require("path"); const wrangler = createRequire(require.resolve("wrangler/package.json")); process.stdout.write(path.join(path.dirname(path.dirname(wrangler.resolve("workerd"))), "..", "@cloudflare", "workerd-linux-64", "bin", "workerd"));' > /tmp/workerd-path \
 && mkdir -p /workerd-bin \
 && cp "$(cat /tmp/workerd-path)" /workerd-bin/workerd \
 && apk add --no-cache binutils \
 && strip /workerd-bin/workerd \
 && apk del binutils

# ==========================================
# Stage 2: Runtime
# ==========================================
FROM frolvlad/alpine-glibc:alpine-3.22

WORKDIR /app

RUN apk add --no-cache ca-certificates \
 && adduser -D -h /app worker

COPY --from=builder /app/dist/index.js ./dist/index.js
COPY --from=builder /workerd-bin/workerd /usr/local/bin/workerd
COPY config.capnp ./

USER worker

EXPOSE 8080

HEALTHCHECK --interval=30s --start-period=10s --retries=3 CMD nc -z 127.0.0.1 8080 || exit 1

CMD ["workerd", "serve", "config.capnp"]
