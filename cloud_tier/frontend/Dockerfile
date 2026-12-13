FROM python:3.11-slim
WORKDIR /app
COPY dist /app/dist
COPY server.py /app/server.py
EXPOSE 80
CMD ["python3", "/app/server.py"]
