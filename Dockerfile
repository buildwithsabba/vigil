# syntax=docker/dockerfile:1
# Vigil: passive early warning for domains you have proven you own.

# --- build stage: turn the source tree into wheels -----------------------
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels .

# --- tools stage: build the external Phase 3 binaries ---------------------
# subfinder (passive subdomain discovery) and nuclei (active exposure checks)
# are ProjectDiscovery Go tools (MIT). Vigil runs them as separate processes
# and never links them, so their licence stays separate from ours.
# Versions are pinned for reproducible builds; bump them deliberately (a newer
# subfinder/nuclei may also require a newer golang base image above).
FROM golang:1.26-bookworm AS tools
ENV CGO_ENABLED=0
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1

# --- runtime stage: only the installed package, no build tooling ---------
FROM python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
LABEL org.opencontainers.image.title="vigil" \
      org.opencontainers.image.description="Open source early warning for your own attack surface" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

# subfinder (passive) and nuclei (active) ship as static binaries from the
# tools stage. A missing one would only disable its own step, but they are
# bundled here so `vigil scan` works out of the box.
COPY --from=tools /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=tools /go/bin/nuclei /usr/local/bin/nuclei

RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-index --find-links=/wheels vigil-security \
 && useradd --create-home --home-dir /home/vigil --uid 10001 --shell /usr/sbin/nologin vigil \
 && mkdir -p /data && chown vigil:vigil /data /home/vigil

USER vigil
WORKDIR /data
VOLUME /data
# HOME must be writable: the first active scan makes nuclei download its
# template set under $HOME/.config and $HOME/nuclei-templates. To keep those
# templates across runs (and avoid re-downloading), mount a volume at /home/vigil.
ENV HOME=/home/vigil \
    VIGIL_CONFIG=/data/vigil.yaml \
    VIGIL_STATE_DIR=/data/.vigil

# No HEALTHCHECK: `watch` sleeps between runs and exposes no port, so a
# liveness probe would only restate "the process exists".
ENTRYPOINT ["vigil"]
CMD ["watch", "--every", "24"]
