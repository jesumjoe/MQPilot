FROM python:3.11-slim

WORKDIR /sim_controller

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY server.py /sim_controller/server.py

EXPOSE 8090
CMD ["python", "server.py"]
