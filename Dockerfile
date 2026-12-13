# syntax=docker/dockerfile:1
#
# Runtime image (no compilation inside the image): install common tools and add the **precompiled Linux binary**.
# The CI binaries job cross-compiles it (pure Go, no QEMU) and places it at
# dist/<TARGETARCH>/artex in the build context. For multi-architecture builds, arm64 only emulates the apt layer,
# not Next/Go compilation, making builds much faster.
#
# To build the image locally, prepare the binary first:
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus frequently used recon tools (adjust as needed).
# Install Node 20.x from NodeSource: bookworm's apt nodejs is 18, while Playwright requires >=20.
# The exact NodeSource package version is pinned below (audit K2) so image
# rebuilds stay reproducible; bump it deliberately, not via @latest drift.
# The setup script itself is downloaded to a file and verified against a
# pinned SHA-256 before execution (never curl|bash): when NodeSource rotates
# setup_20.x the build fails closed until the pin is reviewed and bumped.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip postgresql-client \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x -o /tmp/nodesource-setup.sh \
    && echo "2C4C6683A17B6F4128898A7B521E3C8BB725A99FFAF1B5E32AC97C6FA7D381BE  /tmp/nodesource-setup.sh" | sha256sum -c - \
    && bash /tmp/nodesource-setup.sh \
    && rm -f /tmp/nodesource-setup.sh \
    && apt-get install -y --no-install-recommends nodejs=20.20.2-1nodesource1 \
    && rm -rf /var/lib/apt/lists/*
# Install Playwright MCP and CLI globally so runtime does not download them through npx.
# Exact versions are pinned (audit K3): @latest would silently absorb whatever
# is published on rebuild day. Bump the three together and re-verify below.
# @playwright/mcp: launch browser MCP directly with `npx @playwright/mcp` (already installed globally; no -y/@latest needed).
# @playwright/cli: provides playwright-cli; verify it is executable with --help after installation.
# Install playwright (browser management) and use --with-deps to provision Chromium and its system dependencies,
# so MCP/CLI can run on first launch in the container without downloading a browser.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm install -g @playwright/mcp@0.0.87 @playwright/cli@0.1.26 playwright@1.66.0 \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# Precompiled binary for the corresponding architecture (dist/amd64/artex or dist/arm64/artex)
COPY dist/${TARGETARCH}/artex /app/artex
# Supervisor startup script: restart the process based on its exit code; the in-app one-click update relies on it to replace the binary.
# It also forwards SIGTERM to artex — docker stop only sends the signal to PID 1.
# Without forwarding, artex cannot shut down gracefully and is forcibly killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# Run as an unprivileged user (audit K1). UID/GID are build args so operators
# can match the host ownership of the bind-mounted ./data directory, e.g.:
#   docker build --build-arg ARTEX_UID=$(id -u) --build-arg ARTEX_GID=$(id -g) .
# /app ownership also lets the in-app updater stage/swap binaries as this user.
ARG ARTEX_UID=10001
ARG ARTEX_GID=10001
RUN groupadd -g ${ARTEX_GID} artex \
    && useradd -u ${ARTEX_UID} -g artex -m -s /bin/bash artex \
    && mkdir -p /app/data \
    && chown -R artex:artex /app
USER artex
# Persist data/ (SQLite + jwt.key).
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
