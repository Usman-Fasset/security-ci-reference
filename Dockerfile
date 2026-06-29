# Minimal container for the service. Intentionally carries misconfigurations
# for the deep scan to surface via Trivy (the capability OSV/Gitleaks/Semgrep
# don't cover): no non-root USER, no HEALTHCHECK.
#
# Remediation would add: a pinned base digest, `USER node`, and a HEALTHCHECK.
FROM node:20

WORKDIR /app

COPY package.json pnpm-lock.yaml ./
RUN corepack enable && corepack pnpm install --frozen-lockfile

COPY . .
RUN corepack pnpm build

EXPOSE 3000
# PLANT (Trivy misconfig): container runs as root, no HEALTHCHECK.
CMD ["node", "dist/index.js"]
