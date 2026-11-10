FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt environment.lock ./
RUN uv pip install --system --no-cache -r requirements.txt

COPY . .

CMD ["python", "-m", "pytest", "tests/", "-q"]
