FROM python:3.12.10-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 5005
ENV VULNEX_LAB_CONTAINER=1 VULNEX_LAB_PORT=5005
CMD ["python","app.py"]
