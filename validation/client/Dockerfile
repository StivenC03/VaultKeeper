# Small client image for the validation scripts: each container gets its own IP
# on the "frontend" network, like a separate user (or attacker) machine.
FROM public.ecr.aws/docker/library/python:3.12-slim
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1
RUN pip install requests==2.32.3 pyotp==2.9.0
