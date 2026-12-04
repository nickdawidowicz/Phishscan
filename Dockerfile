FROM python:3.12-slim
RUN useradd -m -u 10001 scanner
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
USER scanner
ENTRYPOINT ["phishscan"]
