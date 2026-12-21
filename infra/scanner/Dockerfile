# Exposure scanner image: the Attesta code plus httpx and nuclei. Build from the repository root:
#   docker build -f infra/scanner/Dockerfile -t <repository-url>:<version-tag> .
FROM public.ecr.aws/lambda/python:3.12

ARG NUCLEI_VERSION=3.11.1
ARG HTTPX_VERSION=1.13.1

RUN dnf install -y unzip && dnf clean all

# Download each release and verify it against the checksums published with it before installing.
RUN set -eux; \
    for tool in nuclei httpx; do \
      if [ "$tool" = nuclei ]; then v="$NUCLEI_VERSION"; else v="$HTTPX_VERSION"; fi; \
      base="https://github.com/projectdiscovery/${tool}/releases/download/v${v}"; \
      file="${tool}_${v}_linux_amd64.zip"; \
      curl -fsSL -o "/tmp/${file}" "${base}/${file}"; \
      curl -fsSL -o "/tmp/${tool}_checksums.txt" "${base}/${tool}_${v}_checksums.txt"; \
      (cd /tmp && grep " ${file}\$" "${tool}_checksums.txt" | sha256sum -c -); \
      unzip -o "/tmp/${file}" "${tool}" -d /usr/local/bin; \
      chmod 0755 "/usr/local/bin/${tool}"; \
      rm -f "/tmp/${file}" "/tmp/${tool}_checksums.txt"; \
    done

# Templates are baked in at build time; Attesta only runs ids that pass its own check-only filter.
ENV HOME=/tmp
RUN nuclei -ut -ud /opt/templates -silent

COPY src/attesta ${LAMBDA_TASK_ROOT}/attesta
CMD ["attesta.jobs.scanner_handler"]
