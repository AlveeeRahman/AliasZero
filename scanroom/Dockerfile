# The room a document is opened in. It holds a document reader and nothing
# else worth taking. Rebuild it often: setup.sh does so every week.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui poppler-utils python3-pil \
    fonts-liberation2 fonts-dejavu-core fonts-noto-core fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*
COPY convert.py /convert.py
USER 65534:65534
ENTRYPOINT ["/usr/bin/python3", "-I", "/convert.py"]
