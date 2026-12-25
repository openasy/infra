# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm DATA_OWNER=1000 openasy-build

# OpenSSH's own client does the SSH (ADR 0031), so this image is Debian slim with openssh-client rather than
# distroless. Node runs the TypeScript sources directly; only production dependencies are copied.
FROM ghcr.io/openasy/base-agent:0.1.0
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=build /out /
# Everything that is written goes to /data, and SSH keys for one connection to /tmp, which compose and the chart
# mount as tmpfs, so the root filesystem can be read-only (ADR 0022).
ENV PORT=8080 INFRA_DB=/data/infra.db
VOLUME /data
EXPOSE 8080
USER node
CMD ["node", "server/main.ts"]
