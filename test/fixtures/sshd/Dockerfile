# Throwaway sshd for the tests. The accounts and passwords here exist nowhere else.
FROM debian:stable-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server sudo procps iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/sh sudopw \
 && useradd -m -s /bin/sh nopass \
 && useradd -m -s /bin/sh plain \
 && useradd -m -s /bin/sh keyuser \
 && printf '%s\n' 'root:smtest-root-pw' 'sudopw:smtest-sudo-pw' 'nopass:smtest-nopass-pw' \
    'plain:smtest-plain-pw' 'keyuser:smtest-key-sudo-pw' | chpasswd \
 && printf '%s\n' 'sudopw ALL=(ALL) ALL' 'keyuser ALL=(ALL) ALL' 'nopass ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/smtest \
 && chmod 440 /etc/sudoers.d/smtest \
 && printf '%s\n' 'PermitRootLogin yes' 'PasswordAuthentication yes' 'MaxStartups 100' > /etc/ssh/sshd_config.d/00-smtest.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
