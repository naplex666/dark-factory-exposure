FROM python:3.12-slim
WORKDIR /app
COPY server.py /app/server.py
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite3
EXPOSE 8080
CMD ["python", "/app/server.py"]
