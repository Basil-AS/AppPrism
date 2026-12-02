FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN apt-get update \
    && apt-get install --no-install-recommends -y libmagic1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin appprism

COPY workers/requirements.txt /tmp/worker-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/worker-requirements.txt \
    && rm /tmp/worker-requirements.txt

COPY --chown=1000:1000 src/appprism /opt/appprism-src/appprism
ENV PYTHONPATH=/opt/appprism-src \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/output \
    TMPDIR=/output
WORKDIR /output
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/python", "-m", "appprism.worker"]
