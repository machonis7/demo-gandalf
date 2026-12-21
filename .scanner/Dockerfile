# syntax=docker/dockerfile:1
# Gandalf image.
#
# Reproducibility: the base image is pinned by digest, every tool by version, and every
# downloaded artifact is verified against a SHA-256 checksum. Bump deliberately (Dependabot
# updates the base digest in all three stages; tool versions are bumped together with their checksums).
# Platforms: linux/amd64, linux/arm64. The licenses label lists the main bundled tools (scanner code MIT, LLVM, Bandit,
# Cppcheck/ShellCheck GPL-3.0, Opengrep LGPL-2.1); the published SBOM is the complete component inventory.

# ---------------------------------------------------------------------------
# Cppcheck (built from source for native SARIF output and the MISRA addon)
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS cppcheck-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates cmake curl g++ ninja-build \
    && rm -rf /var/lib/apt/lists/*

ARG CPPCHECK_VERSION=2.22.0
ARG CPPCHECK_SHA256=d74945deb2d50393430e07596b766f8a779512c7f60dac2a30ea64e059ece57b
RUN curl -fsSL "https://github.com/danmar/cppcheck/archive/refs/tags/${CPPCHECK_VERSION}.tar.gz" -o /tmp/cppcheck.tar.gz \
    && echo "${CPPCHECK_SHA256}  /tmp/cppcheck.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/cppcheck.tar.gz -C /tmp \
    && cmake -S "/tmp/cppcheck-${CPPCHECK_VERSION}" -B /tmp/cppcheck-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DFILESDIR=/usr/local/share/Cppcheck \
    && cmake --build /tmp/cppcheck-build -j"$(nproc)" \
    && DESTDIR=/opt/cppcheck-install cmake --install /tmp/cppcheck-build \
    && strip /opt/cppcheck-install/usr/local/bin/cppcheck \
    && rm -rf /tmp/cppcheck*

# ---------------------------------------------------------------------------
# Gitleaks, rebuilt from the release source with a current Go toolchain and patched
# dependencies (the upstream v8.30.1 binary embeds Go 1.24.11 and vulnerable modules).
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS gitleaks-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*

ARG GO_VERSION=1.27.4
ARG TARGETARCH
ARG GO_SHA256_AMD64=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
ARG GO_SHA256_ARM64=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SRC_SHA256=e90fb266d75837e75894c778bf594ab8e2787f12dce5a62651f21b893eaf9abb
# Module upgrades for CVEs reported by Trivy; remove once an upstream release includes them.
ARG GITLEAKS_MODULE_UPGRADES="golang.org/x/crypto@v0.55.0 golang.org/x/text@v0.41.0 github.com/klauspost/compress@v1.18.7"
ENV PATH="/usr/local/go/bin:${PATH}" GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath
RUN case "${TARGETARCH}" in \
        amd64) GO_SHA256="${GO_SHA256_AMD64}" ;; \
        arm64) GO_SHA256="${GO_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" -o /tmp/go.tgz \
    && echo "${GO_SHA256}  /tmp/go.tgz" | sha256sum -c - \
    && tar -xzf /tmp/go.tgz -C /usr/local \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/archive/refs/tags/v${GITLEAKS_VERSION}.tar.gz" -o /tmp/gitleaks.tgz \
    && echo "${GITLEAKS_SRC_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
    && mkdir -p /src && tar -xzf /tmp/gitleaks.tgz -C /src --strip-components=1 \
    && cd /src \
    && go get ${GITLEAKS_MODULE_UPGRADES} \
    && go mod tidy \
    && go test ./... \
    && go build -ldflags "-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" -o /out/gitleaks . \
    && /out/gitleaks version

# ---------------------------------------------------------------------------
# Downloaded tools (checksum-verified) and Opengrep community rules
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS downloads
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG NODE_VERSION=22.23.5
ARG NODE_SHA256_AMD64=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8
ARG NODE_SHA256_ARM64=2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09
ARG NPM_VERSION=12.2.3
ARG JSCPD_VERSION=4.3.0
ARG SHELLCHECK_VERSION=0.12.0
ARG SHELLCHECK_SHA256_AMD64=28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
ARG SHELLCHECK_SHA256_ARM64=ce1d8583a588c1065afc6808ee2d80746d463228323281e625300b3c5df35491
ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
ARG OPENGREP_RULES_SHA=f1d2b562b414783763fd02a6ed2736eaed622efa
ARG OPENGREP_RULES_SHA256=9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /tmp/dl
# Node.js runtime for jscpd; npm is kept so derived images can add packages. The npm bundled with
# Node 22 ships vulnerable dependencies, so it is replaced with a current pinned release.
RUN case "${TARGETARCH}" in \
        amd64) NODE_ARCH=x64; SC_ARCH=x86_64; OG_ARCH=x86; NODE_SHA256="${NODE_SHA256_AMD64}"; \
               SHELLCHECK_SHA256="${SHELLCHECK_SHA256_AMD64}"; OPENGREP_SHA256="${OPENGREP_SHA256_AMD64}" ;; \
        arm64) NODE_ARCH=arm64; SC_ARCH=aarch64; OG_ARCH=aarch64; NODE_SHA256="${NODE_SHA256_ARM64}"; \
               SHELLCHECK_SHA256="${SHELLCHECK_SHA256_ARM64}"; OPENGREP_SHA256="${OPENGREP_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && fetch() { curl -fsSL "$1" -o "$2" && echo "$3  $2" | sha256sum -c -; } \
    && export PATH="/out/node/bin:${PATH}" \
    && mkdir -p /out/bin /out/node /out/rules \
    && fetch "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" node.tar.xz "${NODE_SHA256}" \
    && tar -xJf node.tar.xz -C /out/node --strip-components=1 \
    && /out/node/bin/npm install -g --prefix /out/node --no-audit --no-fund "npm@${NPM_VERSION}" \
    && /out/node/bin/npm install -g --prefix /out/jscpd --omit=dev --no-audit --no-fund "jscpd@${JSCPD_VERSION}" \
    && rm -rf /out/node/share /out/node/*.md \
    && find /out/jscpd -type f \( -name '*.md' -o -name '*.map' -o -name '*.ts' \) -delete \
    && fetch "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.${SC_ARCH}.tar.xz" shellcheck.tar.xz "${SHELLCHECK_SHA256}" \
    && tar -xJf shellcheck.tar.xz && install -m 0755 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck" /out/bin/shellcheck \
    && fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${OG_ARCH}" opengrep "${OPENGREP_SHA256}" \
    && install -m 0755 opengrep /out/bin/opengrep \
    && fetch "https://github.com/opengrep/opengrep-rules/archive/${OPENGREP_RULES_SHA}.tar.gz" rules.tar.gz "${OPENGREP_RULES_SHA256}" \
    && mkdir -p rules && tar -xzf rules.tar.gz -C rules --strip-components=1 \
    && rm -rf /tmp/dl/*.tar.* /tmp/dl/opengrep /tmp/dl/shellcheck-*

COPY .scanner/registry-rules.txt /tmp/registry-rules.txt
WORKDIR /tmp/dl/rules
RUN { grep -rlE '^\s*mode:\s*taint' python --include='*.yaml' | grep -vE '\.test\.yaml$|\.fixed\.' ; \
      grep -vE '^\s*(#|$)' /tmp/registry-rules.txt ; } \
    | while read -r rule; do mkdir -p "/out/rules/$(dirname "${rule}")" && cp "${rule}" "/out/rules/${rule}"; done \
    && cp LICENSE /out/rules/LICENSE

# ---------------------------------------------------------------------------
# Final image
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ARG SCANNER_VERSION=dev
ARG SCANNER_DOCS_URL=https://github.com/machonis7/demo-gandalf/blob/main/docs/USAGE.md
ARG LLVM_VERSION=18
ARG RUFF_VERSION=0.17.6
ARG BANDIT_VERSION=1.9.4
ARG VULTURE_VERSION=2.16

LABEL org.opencontainers.image.title="gandalf" \
      org.opencontainers.image.source="https://github.com/machonis7/demo-gandalf" \
      org.opencontainers.image.description="PR-native static analysis for C/C++, Python and Bash (memory safety, UB, taint, standards, quality, secrets, duplication)" \
      org.opencontainers.image.version="${SCANNER_VERSION}" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND GPL-3.0-or-later AND LGPL-2.1-only"

ENV DEBIAN_FRONTEND=noninteractive \
    SCANNER_VERSION=${SCANNER_VERSION} \
    SCANNER_DOCS_URL=${SCANNER_DOCS_URL} \
    PATH="/opt/scanner-venv/bin:/opt/jscpd/bin:/opt/node/bin:/usr/local/bin:${PATH}" \
    CC=clang \
    CXX=clang++ \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# No gcc/build-essential: clang is the compiler for CMake configure; libstdc++/libc headers
# keep the analysis identical to a GCC-based build environment.
RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        "clang-${LLVM_VERSION}" \
        "clang-tidy-${LLVM_VERSION}" \
        cmake \
        git \
        jq \
        libc6-dev \
        libstdc++-13-dev \
        ninja-build \
        python3 \
        python3-venv \
        tini \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /usr/share/info/* \
    && ln -sf "/usr/bin/clang-tidy-${LLVM_VERSION}" /usr/local/bin/clang-tidy \
    && ln -sf "/usr/bin/clang-${LLVM_VERSION}" /usr/local/bin/clang \
    && ln -sf "/usr/bin/clang++-${LLVM_VERSION}" /usr/local/bin/clang++

RUN python3 -m venv /opt/scanner-venv \
    && /opt/scanner-venv/bin/pip install --no-cache-dir \
        "ruff==${RUFF_VERSION}" \
        "bandit[sarif]==${BANDIT_VERSION}" \
        "vulture==${VULTURE_VERSION}" \
    && find /opt/scanner-venv -type d -name '__pycache__' -prune -exec rm -rf {} +

COPY --from=cppcheck-builder /opt/cppcheck-install/usr/local /usr/local
COPY --from=downloads /out/node /opt/node
COPY --from=downloads /out/jscpd /opt/jscpd
COPY --from=downloads /out/bin/ /usr/local/bin/
COPY --from=gitleaks-builder /out/gitleaks /usr/local/bin/gitleaks
COPY --from=downloads /out/rules /opt/scanner/rules/registry
COPY .scanner/rules /opt/scanner/rules/custom
COPY .scanner/gitleaks.toml /opt/scanner/gitleaks.toml
COPY --chmod=0755 .scanner/to_sarif.py /usr/local/bin/to_sarif.py
COPY --chmod=0755 cli/github_pr.py /usr/local/bin/github_pr.py
COPY --chmod=0755 .scanner/policy.py /usr/local/bin/policy.py
COPY --chmod=0755 .scanner/entrypoint.sh /usr/local/bin/entrypoint.sh

# Self-test: every tool starts and the rule set is valid.
RUN mkdir -p /tmp/empty \
    && opengrep scan --validate --config /opt/scanner/rules /tmp/empty \
    && clang-tidy --version && clang++ --version && cppcheck --version \
    && ruff --version && bandit --version && vulture --version \
    && shellcheck --version && gitleaks version && jscpd --version \
    && policy.py --help >/dev/null && python3 -c "import yaml" \
    && test -f /usr/local/share/Cppcheck/addons/misra.py \
    && rm -rf /tmp/empty /root/.opengrep /root/.semgrep

# The analysis never runs as root. Started as root (default), the entrypoint immediately drops
# to the owner of the mounted workspace, so reports belong to the caller without extra flags.
# Started with `--user` (e.g. Kubernetes runAsNonRoot), that user is used as-is.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
WORKDIR /workspace

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
