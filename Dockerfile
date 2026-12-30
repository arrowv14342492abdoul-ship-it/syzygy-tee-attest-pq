# syntax=docker/dockerfile:1.7
FROM node:22-alpine

LABEL org.opencontainers.image.title="SYZYGY TEE-Attest-PQ" \
      org.opencontainers.image.description="Real Binary Hardware TEE Quote Verifier (AMD SEV-SNP / Intel TDX v4 / AWS Nitro) + Fail-Closed FIPS 204 ML-DSA-87 Inference Receipts" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Syzygy Holdings B.V."

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund || npm install --omit=dev --no-audit --no-fund

COPY bin ./bin
COPY src ./src
COPY LICENSE NOTICE README.md SECURITY.md ./

USER node

HEALTHCHECK --interval=60s --timeout=5s --retries=2 \
  CMD node /app/bin/tee-attest-pq.mjs --version || exit 1

ENTRYPOINT ["node", "/app/bin/tee-attest-pq.mjs"]
CMD ["selftest"]
