#!/bin/sh
# Target: fresh log file, syslog, then SSH in the foreground.
mkdir -p /var/log/lab && : > /var/log/lab/linux_auth.txt
rsyslogd
exec /usr/sbin/sshd -D
