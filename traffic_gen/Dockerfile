FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /traffic_gen/requirements.txt
RUN pip install --no-cache-dir -r /traffic_gen/requirements.txt

COPY entrypoint.sh /traffic_gen/entrypoint.sh
RUN chmod +x /traffic_gen/entrypoint.sh

WORKDIR /traffic_gen
ENTRYPOINT ["/traffic_gen/entrypoint.sh"]
