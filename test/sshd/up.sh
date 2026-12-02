#!/bin/sh
# 生成测试密钥并在 127.0.0.1:2222 启动测试 sshd（只用于本地测试）
set -e
cd "$(dirname "$0")/../.."
F=test/fixtures
mkdir -p "$F"
[ -e "$F/id_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -f "$F/id_ed25519" -C test-ed25519
[ -e "$F/id_rsa" ] || ssh-keygen -q -t rsa -b 3072 -N '' -f "$F/id_rsa" -C test-rsa
[ -e "$F/id_ed25519_pass" ] || ssh-keygen -q -t ed25519 -N 'keypass789' -f "$F/id_ed25519_pass" -C test-pass
cat "$F/id_ed25519.pub" "$F/id_rsa.pub" "$F/id_ed25519_pass.pub" > test/sshd/authorized_keys
docker build -q -t cf-ssh-gateway-testsshd test/sshd >/dev/null
docker rm -f cf-ssh-gateway-testsshd >/dev/null 2>&1 || true
# --hostname：cfssh-target 只在容器里能解析，跳板测试用它当「只有跳板能到的内网地址」
docker run -d --name cf-ssh-gateway-testsshd --hostname cfssh-target -p 127.0.0.1:2222:22 cf-ssh-gateway-testsshd >/dev/null
sleep 1
docker exec cf-ssh-gateway-testsshd sh -c 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done'
