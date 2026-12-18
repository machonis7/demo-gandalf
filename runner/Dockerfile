# Self-hosted GitHub runner used as the Gandalf builder (see docker-compose.yml).
FROM ghcr.io/actions/actions-runner:latest
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gh git python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 start.sh /usr/local/bin/start-runner.sh
RUN mkdir -p /work /state && chown runner:runner /work /state
USER runner
ENTRYPOINT ["/usr/local/bin/start-runner.sh"]
