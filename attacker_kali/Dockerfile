FROM kalilinux/kali-rolling
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    hydra \
    mosquitto-clients \
    nmap \
    iproute2 \
    --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

CMD ["tail", "-f", "/dev/null"]
