# Stage 0 of docs/t3-session-verification.md: T3 installed the way the Annex template will install it,
# as a non-root user, in a throwaway container. Nothing here talks to Annex.
FROM ubuntu:24.04
ARG T3CODE_VERSION=0.1.13
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git iproute2 jq procps python3 tar unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash agent
USER agent
WORKDIR /home/agent
ENV PATH=/home/agent/.local/bin:$PATH
# Keep the exact installer that ran, and its hash, so the result can be pinned.
RUN curl -fsSL https://t3.codes/install.sh -o /home/agent/install.sh \
 && sha256sum /home/agent/install.sh > /home/agent/install.sh.sha256 \
 && T3CODE_VERSION=$T3CODE_VERSION sh /home/agent/install.sh > /home/agent/install.log 2>&1 \
 || { tail -c 2000 /home/agent/install.log; exit 1; }
