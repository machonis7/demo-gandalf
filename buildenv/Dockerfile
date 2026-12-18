# Build environment of one package: Debian bookworm, the package's own build dependencies (debian/control)
# and the tools that record the build for the scanner. Built by `gandalf build`, one tag per debian/control.
FROM debian:bookworm@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        bear build-essential ca-certificates ccache devscripts equivs fakeroot git python3 \
    && rm -rf /var/lib/apt/lists/*
# Debian has no ccache links for cc and c++, the names configure scripts and make use first.
RUN ln -s ../../bin/ccache /usr/lib/ccache/cc && ln -s ../../bin/ccache /usr/lib/ccache/c++
COPY control /tmp/control
RUN apt-get update \
    && cd /tmp && mk-build-deps --install --remove --tool 'apt-get -y --no-install-recommends' /tmp/control \
    && rm -rf /var/lib/apt/lists/* /tmp/*
COPY --chmod=0755 gandalf-build gandalf-prepare /usr/local/bin/
WORKDIR /workdir/src
