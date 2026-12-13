FROM python:3.12.10-slim
WORKDIR /app
COPY app.py .
# Container-only opt-in: compose publishes 127.0.0.1:8081 on the host.
ENV VULNEX_LAB_CONTAINER=1
CMD ["python", "app.py", "--host", "0.0.0.0", "--port", "$VULNEX_LAB_PORT"]
