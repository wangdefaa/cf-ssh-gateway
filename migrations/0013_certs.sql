-- 主机 CA：主机出示由这些 CA 签发的证书、证书里写着它的主机名、在有效期内时，不用单独登记公钥也能连。
-- 只对没登记过公钥的主机起作用：登记过的按登记的比对（见 docs/security.md）。
-- hosts 是 JSON 数组，OpenSSH 风格的通配（* 和 ?），这把 CA 只负责能匹配上的主机
CREATE TABLE host_cas (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  key_type TEXT NOT NULL,
  -- 「类型 base64」，不带注释
  public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,
  hosts TEXT NOT NULL,
  comment TEXT NOT NULL DEFAULT '',
  added_at INTEGER NOT NULL,
  added_by TEXT NOT NULL
);

-- 用户证书：为 1 时 key_id 指的密钥库密钥当用户 CA，每次连接临时生成一把 ed25519 密钥、签一张几分钟有效的证书登录
-- （目标机 sshd 用 TrustedUserCAKeys 信任这把密钥的公钥）。为 0 时照旧直接用这把密钥登录
ALTER TABLE connections ADD COLUMN key_cert INTEGER NOT NULL DEFAULT 0;
