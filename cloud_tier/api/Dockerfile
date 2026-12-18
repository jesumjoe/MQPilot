FROM python:3.11-slim

WORKDIR /cloud_tier/api

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

CMD ["python", "-m", "flask", "run", "--host=0.0.0.0"]
