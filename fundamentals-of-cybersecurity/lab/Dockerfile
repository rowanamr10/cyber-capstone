# One image for the Linux target and the attacker. Lab only: weak password on purpose.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server openssh-client rsyslog sudo cron nftables sshpass && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash deploy && echo 'deploy:deploy123' | chpasswd && usermod -aG sudo deploy \
    && mkdir -p /run/sshd && ssh-keygen -A
COPY start.sh attack.sh /
COPY rsyslog.conf /etc/rsyslog.conf
# Windows checkouts add CR characters that Linux cannot run.
RUN sed -i 's/\r$//' /start.sh /attack.sh /etc/rsyslog.conf
