ARG DEBIAN_RELEASE=trixie-slim
FROM debian:${DEBIAN_RELEASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
    nftables iptables iproute2 procps python3 systemd systemd-sysv shellcheck util-linux \
    && rm -rf /var/lib/apt/lists/*
ENV container=docker NFTMGR_INTEGRATION=1
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
