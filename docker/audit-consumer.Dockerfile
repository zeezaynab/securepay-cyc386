# syntax=docker/dockerfile:1
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /venv
COPY src/audit-consumer/requirements.txt /tmp/requirements.txt
RUN /venv/bin/pip install --require-virtualenv -r /tmp/requirements.txt

FROM python:3.12-slim
LABEL org.opencontainers.image.title="securepay-audit-consumer"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /venv /venv
WORKDIR /srv
COPY --chown=root:root --chmod=0444 src/audit-consumer/consumer.py ./consumer.py
USER 10001:10001
CMD ["python", "consumer.py"]
