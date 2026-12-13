# ARTEX sandbox toolbox image.
#
# Built on demand by the server (first sandbox use) from this embedded
# Dockerfile when the configured image is missing; operators may pre-build
# it (`docker build -t artex-sandbox:latest sandbox/`) or point
# ARTEX_SANDBOX_IMAGE at their own equivalent. Commands run non-interactively
# through `docker exec`; the container's init process is just `sleep infinity`
# (replaced at `docker run` time), so nothing here needs an entrypoint.
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        wget \
        jq \
        python3 \
        python3-pip \
        ripgrep \
        fd-find \
        dnsutils \
        iputils-ping \
        iproute2 \
        procps \
        git \
    && rm -rf /var/lib/apt/lists/*

# fd-find ships the binary as `fdfind` on Debian; expose the usual name.
RUN ln -s "$(command -v fdfind)" /usr/local/bin/fd

# Unprivileged in-container user (the server also passes the host task
# owner's uid:gid via --user so bind-mounted files keep sane ownership).
RUN useradd -m -u 1000 sandbox
USER sandbox
WORKDIR /work
