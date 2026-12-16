# VaultKeeper application image (AD, Section 8.5).
# Official Docker images, pulled from the Amazon ECR Public mirror of Docker Hub
# (public.ecr.aws/docker/library): same images, without the Docker Hub pull limits
# that make anonymous pulls on CI runners fail with "429 Too Many Requests".
# Build stage: install the pinned dependencies and the package into a virtualenv.
FROM public.ecr.aws/docker/library/python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt ./
RUN python -m venv /opt/venv && /opt/venv/bin/pip install -r requirements.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN /opt/venv/bin/pip install --no-deps .

# Runtime stage: only the virtualenv and the migrations, run as a non-root user.
FROM public.ecr.aws/docker/library/python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin vaultkeeper
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY alembic.ini ./
COPY migrations ./migrations
USER 10001
EXPOSE 8443
# The certificate is self-signed, so the local health probe skips verification.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import ssl, urllib.request; urllib.request.urlopen('https://localhost:8443/health', context=ssl._create_unverified_context(), timeout=4)"]
CMD ["uvicorn", "vaultkeeper.app:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8443", \
     "--ssl-keyfile", "/run/secrets/tls_key", "--ssl-certfile", "/run/secrets/tls_cert", \
     "--no-server-header"]
