FROM python:3.12-slim

WORKDIR /app
COPY . .

# Pure stdlib — nothing to install.
RUN python -m compileall . -q

# Bind all interfaces — inside a container, 127.0.0.1 is unreachable through
# the port mapping. Compose and `docker run -e SIFT_HOST=...` can override.
ENV SIFT_HOST=0.0.0.0
# Unbuffered stdout so `docker logs` shows the banner and warnings live.
ENV PYTHONUNBUFFERED=1

EXPOSE 8000
CMD ["python", "sift.py"]
