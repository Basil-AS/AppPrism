FROM python:3.13-slim-trixie

RUN apt-get update \
    && apt-get install --no-install-recommends -y openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin appprism

COPY --chown=root:root src/appprism /opt/appprism-src/appprism
RUN chmod -R a+rX /opt/appprism-src/appprism

ENV PYTHONPATH=/opt/appprism-src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/output \
    TMPDIR=/output

WORKDIR /output
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/python", "-m", "appprism.worker"]
