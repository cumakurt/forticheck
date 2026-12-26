# FortiCheck — FortiGate configuration security analyzer
#
# Run with current directory mounted so config and output use your local files:
#   docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze -c sample.conf -o /workspace/report.html

FROM python:3.12-slim

LABEL maintainer="Cuma KURT <cumakurt@gmail.com>"
LABEL description="FortiCheck - FortiGate firewall configuration security analysis"

# Avoid writing bytecode and set unbuffered output
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /workspace

# Chromium prints the HTML report to PDF.
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

ENV FORTICHECK_CHROMIUM=/usr/bin/chromium

# Install package and dependencies
COPY pyproject.toml .
COPY forticheck/ forticheck/
COPY README.md LICENSE ./

RUN pip install --no-cache-dir . && mkdir -p /data && chown 10001:10001 /data

# Default: run forticheck; override with full command (e.g. forticheck analyze -c ...)
ENTRYPOINT ["forticheck"]
CMD ["--help"]
