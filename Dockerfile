FROM node:22-alpine AS builder
WORKDIR /app

COPY web/package*.json ./web/
RUN cd web && npm ci

COPY coordinator/package*.json ./coordinator/
RUN cd coordinator && npm ci

COPY web ./web
RUN cd web && npm run build

COPY coordinator ./coordinator
RUN cd coordinator && npm run build

FROM node:22-alpine
WORKDIR /app

COPY coordinator/package*.json ./coordinator/
RUN cd coordinator && npm ci --omit=dev

COPY --from=builder /app/coordinator/dist ./coordinator/dist
COPY --from=builder /app/web/dist ./web/dist

ENV NODE_ENV=production
ENV STATIC_DIR=/app/web/dist
EXPOSE 8080

CMD ["node", "coordinator/dist/index.js"]
