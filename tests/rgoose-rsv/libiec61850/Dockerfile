FROM debian:trixie
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
        build-essential cmake tcpdump iproute2 python3 procps \
    && rm -rf /var/lib/apt/lists/*
