FROM debian:13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server sudo \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
RUN useradd -m -s /bin/bash tester && echo 'tester:testpass123' | chpasswd \
 && useradd -m -s /bin/bash admin2 && echo 'admin2:adminpass456' | chpasswd \
 && echo 'tester ALL=(ALL) ALL' > /etc/sudoers.d/tester
COPY authorized_keys /home/tester/.ssh/authorized_keys
RUN chown -R tester:tester /home/tester/.ssh && chmod 700 /home/tester/.ssh \
 && chmod 600 /home/tester/.ssh/authorized_keys \
 && printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/test.conf
# 提权测试：nopw 用免密 sudo；su 切到 admin2 用 admin2 的密码。追加在后面，前面的层（含主机密钥）保持缓存
RUN useradd -m -s /bin/bash nopw && echo 'nopw:nopwpass321' | chpasswd \
 && echo 'nopw ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/nopw && chmod 440 /etc/sudoers.d/nopw
# OpenSSH 10 默认按来源惩罚（authfail 等）：e2e 故意登录失败的用例攒够后，sshd 会在握手前直接丢掉后面的连接
RUN echo 'PerSourcePenalties no' >> /etc/ssh/sshd_config.d/test.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
