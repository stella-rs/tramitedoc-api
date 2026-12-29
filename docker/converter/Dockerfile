# DOCX → PDF for the template test signatures: Gotenberg with LibreOffice only, on :3000. Internal service: it has no
# authentication, never publish it. Build: docker build -t tramitedoc-converter docker/converter
FROM gotenberg/gotenberg:8.40.0-libreoffice

# The SGD templates use Arial Narrow; without its metric equivalent, lines wrap and pages are added.
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-liberation-sans-narrow \
    && rm -rf /var/lib/apt/lists/*
USER gotenberg

# A template can't make the server fetch anything (linked images, internal addresses) nor call other hosts.
ENV LIBREOFFICE_DENY_PRIVATE_IPS=true \
    LIBREOFFICE_DENY_PUBLIC_IPS=true \
    API_DOWNLOAD_FROM_DENY_PRIVATE_IPS=true \
    API_DOWNLOAD_FROM_DENY_PUBLIC_IPS=true \
    WEBHOOK_DENY_PRIVATE_IPS=true \
    WEBHOOK_DENY_PUBLIC_IPS=true \
    API_BODY_LIMIT=20MB
