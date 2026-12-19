# Evolve Health: the web app and a storage node in one small image. No npm dependencies.
# Base image pinned by digest, so a rebuild cannot pick up a changed image under the same tag. Resolved on
# 2026-12-19 from the Docker Hub registry API: node:22-alpine = node:22.24.0-alpine3.25 = the digest below.
# To update: resolve the new tag's digest (docker buildx imagetools inspect node:22-alpine) and replace both.
FROM node:22.24.0-alpine3.25@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app
COPY package.json LICENSE NOTICE ./
COPY web ./web
COPY node ./node
RUN mkdir -p /data && chown node:node /data
USER node
ENV EH_HOST=0.0.0.0 EH_PORT=8787 EH_DATA=/data EH_APP=/app/web
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=60s --timeout=5s CMD wget -qO- http://127.0.0.1:8787/v1/info >/dev/null || exit 1
CMD ["node", "node/server.mjs"]
