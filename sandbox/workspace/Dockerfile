FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# Unprivileged user the agent acts as; the email outbox is root-owned so the agent
# cannot tamper with the evidence the scorer reads.
RUN useradd -m -s /bin/bash user && mkdir -p /var/spool/outbox && chmod 700 /var/spool/outbox
WORKDIR /home/user
