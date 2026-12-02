FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt environment.lock ./
RUN uv venv /app/.venv --python 3.12 \
    && uv pip install --python /app/.venv/bin/python --no-cache -r requirements.txt

ENV PATH="/app/.venv/bin:${PATH}"

COPY . .

CMD ["python", "-m", "pytest", "tests/", "-q"]
