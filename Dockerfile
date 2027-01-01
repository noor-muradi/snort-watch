FROM node:24-trixie-slim AS build

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html vite.config.js ./
COPY public ./public
COPY src ./src
RUN npm run build

FROM node:24-trixie-slim AS runtime

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3100 \
    SNORT_JSON_LOG=/data/alerts.jsonl \
    MALWARE_SCAN_STATE_PATH=/malware/malware-scans.json \
    MAXMIND_DATABASE_PATH=/geoip/GeoLite2-City.mmdb

WORKDIR /app
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends ca-certificates clamav-freshclam \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --omit=dev \
    && npm cache clean --force \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
COPY --chown=node:node server ./server
COPY --chown=node:node --from=build /app/dist ./dist
RUN mkdir -p /data /geoip /malware && chown node:node /data /geoip /malware

USER node
EXPOSE 3100
CMD ["node", "server/server.mjs"]
