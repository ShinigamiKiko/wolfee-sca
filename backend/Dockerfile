# backend/Dockerfile
# Build Go binary + download vuln data in one builder stage
FROM golang:1.24-alpine AS builder

RUN apk add --no-cache ca-certificates wget unzip jq
# Grype v0.87+ added EPSS to JSON output, v0.90+ added CVSS v4. We pin to a
# recent stable so the backend parser sees these fields. If you bump this,
# verify our grypeMatch struct in grype_helper.go still matches the schema.
ARG GRYPE_VERSION=v0.111.0

# Force module proxy usage in container builds.
# This avoids VCS fallback (which would require `git` in the image).
ENV GOPROXY=https://proxy.golang.org

# Default wget knobs for every data download in this stage. Without retries
# a single flaky packet on a 200MB OSV zip kills the whole build and
# invalidates the layer cache. Keep aligned across all RUNs so partial
# failures don't surprise CI (`docker build` exit 1) and per-step layers
# remain reproducible.
ARG WGET_OPTS="--tries=5 --timeout=120 --waitretry=10 --retry-connrefused"

WORKDIR /app

# ── Download vulnerability data ───────────────────────────────
RUN mkdir -p /data/osv/npm /data/osv/pypi /data/osv/maven \
             /data/osv/go  /data/osv/cargo /data/osv/nuget \
             /data/osv/rubygems /data/osv/packagist /data/poc

# KEV
RUN wget -q $WGET_OPTS -O /data/kev.json \
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" && \
    echo "[OK] KEV: $(grep -o '"cveID"' /data/kev.json | wc -l) entries"

# EPSS — cyentia bulk CSV; fall back to first.org paginated API on network failure
RUN if wget -q $WGET_OPTS -O /tmp/epss.csv.gz "https://epss.cyentia.com/epss_scores-current.csv.gz" 2>/dev/null; then \
      gunzip /tmp/epss.csv.gz && mv /tmp/epss.csv /data/epss.csv && \
      echo "[OK] EPSS cyentia: $(wc -l < /data/epss.csv) rows"; \
    else \
      echo "[WARN] cyentia unreachable, falling back to first.org API"; \
      printf 'cve,epss,percentile\n' > /data/epss.csv; \
      offset=0; limit=10000; rows=0; \
      while true; do \
        batch=$(wget -q -O- "https://api.first.org/data/v1/epss?limit=${limit}&offset=${offset}"); \
        count=$(echo "$batch" | jq '.data | length'); \
        [ "$count" -eq 0 ] && break; \
        echo "$batch" | jq -r '.data[] | "\(.cve),\(.epss),\(.percentile)"' >> /data/epss.csv; \
        rows=$((rows + count)); \
        [ "$count" -lt "$limit" ] && break; \
        offset=$((offset + limit)); \
      done; \
      echo "[OK] EPSS first.org: ${rows} entries"; \
    fi

# Toxic repos
RUN wget -q $WGET_OPTS -O /data/toxic.json \
      "https://raw.githubusercontent.com/toxic-repos/toxic-repos/main/data/json/toxic-repos.json" && \
    echo "[OK] Toxic: $(grep -o '"name"' /data/toxic.json | wc -l) entries"

# OSV — all ecosystems in parallel.
# A serial fan-out used to cost 7 layer-invalidations on every flaky
# network blip; bundling into one RUN and downloading 4 zips at a time
# both shaves wall-time and means a partial failure retries the whole
# OSV step on the next `docker build` instead of poisoning intermediate
# layers with half-extracted directories.
RUN set -eux; \
    download_osv() { \
      eco="$1"; path="$2"; \
      wget -q $WGET_OPTS -O "/tmp/${eco}.zip" \
        "https://osv-vulnerabilities.storage.googleapis.com/${path}/all.zip" && \
      unzip -q "/tmp/${eco}.zip" -d "/data/osv/${eco}" && \
      rm -f "/tmp/${eco}.zip" && \
      echo "[OK] OSV/${eco}: $(ls /data/osv/${eco} | wc -l) vulns"; \
    }; \
    run_batch() { \
      pids=""; rc=0; \
      for spec in "$@"; do \
        eco="${spec%%:*}"; path="${spec#*:}"; \
        download_osv "$eco" "$path" & pids="$pids $!"; \
      done; \
      for p in $pids; do wait "$p" || rc=1; done; \
      return $rc; \
    }; \
    run_batch npm:npm pypi:PyPI maven:Maven go:Go; \
    run_batch cargo:crates.io nuget:NuGet rubygems:RubyGems packagist:Packagist

# PoC-in-GitHub index (year index files only, not per-CVE JSONs — those fetched at scan time)
RUN for YEAR in $(seq 2015 $(date +%Y)); do \
      wget -q $WGET_OPTS \
        -O /tmp/poc_idx.html \
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${YEAR}/" 2>/dev/null || true; \
      grep -oE '"CVE-[0-9]+-[0-9]+\.json"' /tmp/poc_idx.html 2>/dev/null | \
        tr -d '"' > /data/poc/${YEAR}_index.txt || true; \
    done && rm -f /tmp/poc_idx.html && \
    echo "[OK] PoC index: $(cat /data/poc/*_index.txt 2>/dev/null | wc -l) CVEs total"

# ── NVD CVSS data (fkie-cad community reconstruction) ────────
# Downloads yearly CVE-YYYY.json feeds. Only recent years to keep image smaller.
# Older CVE data still covered by OSV.
#
# Failure in this step is fatal. Earlier we papered over wget errors with
# `|| echo "[SKIP]"` and the runtime would silently end up with an empty
# /data/nvd, killing GHSA→CVE CVSS enrichment without any signal at boot.
RUN apk add --no-cache xz && mkdir -p /data/nvd && \
    set -eux; \
    for YEAR in $(seq 2018 $(date +%Y)); do \
      wget -q $WGET_OPTS \
        -O /data/nvd/CVE-${YEAR}.json.xz \
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-${YEAR}.json.xz"; \
      xz -d /data/nvd/CVE-${YEAR}.json.xz; \
      echo "[OK] NVD ${YEAR}: $(wc -c < /data/nvd/CVE-${YEAR}.json) bytes"; \
    done && \
    echo "[OK] NVD total: $(du -sh /data/nvd)"

# ── PoC-in-GitHub — full clone for offline lookups ───────────
RUN apk add --no-cache git && \
    git clone --depth=1 --single-branch \
      https://github.com/nomi-sec/PoC-in-GitHub.git /tmp/poc-repo && \
    for YEAR in $(seq 2015 $(date +%Y)); do \
      if [ -d /tmp/poc-repo/${YEAR} ]; then \
        cp -r /tmp/poc-repo/${YEAR} /data/poc/${YEAR} && \
        ls /data/poc/${YEAR}/*.json 2>/dev/null | xargs -n1 basename 2>/dev/null > /data/poc/${YEAR}_index.txt || true; \
      fi; \
    done && \
    rm -rf /tmp/poc-repo && \
    echo "[OK] PoC: $(find /data/poc -name '*.json' | wc -l) CVE JSON files"

# ── ossf/malicious-packages (independent feed, merged with OSV MAL-* dumps) ──
# OSV.dev ingests this repo but with a lag of hours-to-days. Bundling the
# upstream tree gives us a second source the indexer can compare against
# and surface discrepancies per package in the UI.
RUN git clone --depth=1 --single-branch \
      https://github.com/ossf/malicious-packages.git /data/malware-ossf && \
    rm -rf /data/malware-ossf/.git && \
    echo "[OK] OSSF malicious-packages: $(find /data/malware-ossf/osv/malicious -name 'MAL-*.json' 2>/dev/null | wc -l) MAL files"

RUN echo "=== Data ready ===" && du -sh /data

# ── Grype binary + DB (baked into image; no runtime download) ───────────────
RUN set -eux; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64) grype_arch="amd64" ;; \
      aarch64) grype_arch="arm64" ;; \
      *) echo "unsupported arch: $arch" && exit 1 ;; \
    esac; \
    os="linux"; \
    ver="${GRYPE_VERSION#v}"; \
    tar="grype_${ver}_${os}_${grype_arch}.tar.gz"; \
    url="https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}/${tar}"; \
    wget -q $WGET_OPTS -O "/tmp/${tar}" "$url"; \
    tar -xzf "/tmp/${tar}" -C /tmp grype; \
    install -m 0755 /tmp/grype /usr/local/bin/grype; \
    mkdir -p /data/grype/db; \
    GRYPE_DB_CACHE_DIR=/data/grype/db GRYPE_CHECK_FOR_APP_UPDATE=false /usr/local/bin/grype db update; \
    rm -f "/tmp/${tar}" /tmp/grype

# ── Build Go binary ───────────────────────────────────────────
COPY go.mod go.sum ./
RUN go mod download
ARG SOURCE_REV=dev
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o sca-server \
    ./cmd/server

# ── Pre-compute malware index gob cache ───────────────────────
# Walking ~450K MAL-*.json files at every container start used to cost
# ~5 minutes on slow disks (WSL2). Build the index once here so the
# runtime image just deserializes /data/malware-index.gob in <1s.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /usr/local/bin/buildmalwarecache \
    ./cmd/buildmalwarecache && \
    WOLFEE_DATA_DIR=/data /usr/local/bin/buildmalwarecache && \
    ls -lh /data/malware-index.gob

# ── Final image ───────────────────────────────────────────────
FROM alpine:3.19 AS final

RUN apk add --no-cache ca-certificates wget

# Copy vulnerability data from builder
COPY --from=builder /data /data
COPY --from=builder /usr/local/bin/grype /usr/local/bin/grype

# Copy binary and migrations together under /app
COPY --from=builder /app/sca-server  /app/sca-server
COPY --from=builder /app/migrations  /app/migrations

WORKDIR /app

ENV WOLFEE_DATA_DIR=/data
ENV WOLFEE_GRYPE_BIN=/usr/local/bin/grype
ENV WOLFEE_GRYPE_DB_DIR=/data/grype/db
# Make the migrations path explicit so the binary works even if WORKDIR
# is overridden (custom k8s securityContext, sidecar wrappers, etc.).
ENV WOLFEE_MIGRATIONS_DIR=/app/migrations

EXPOSE 4000
ENTRYPOINT ["/app/sca-server"]
