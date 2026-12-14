FROM python:3.12.10-slim
WORKDIR /app
COPY app.py .
ENV VULNEX_LAB_CONTAINER=1 VULNEX_LAB_PORT=8081
CMD ["python", "app.py"]
