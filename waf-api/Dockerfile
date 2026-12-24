FROM python:3.11-alpine
WORKDIR /app
RUN adduser -D app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
RUN mkdir -p /data && chown app /data
USER app
ENV WAF_DATA_DIR=/data
EXPOSE 8080
CMD ["python","-m","uvicorn","app:app","--host","0.0.0.0","--port","8080"]