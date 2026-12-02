-- 密钥库：私钥只存 AES-256-GCM 密文，附加数据绑定密钥 id
CREATE TABLE ssh_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  key_type TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  public_key TEXT NOT NULL,
  comment TEXT NOT NULL DEFAULT '',
  encrypted INTEGER NOT NULL DEFAULT 0,
  secret_iv TEXT NOT NULL,
  secret_ct TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL
);

-- 连接引用密钥库里的密钥时 key_id 非空，此时 secret_iv / secret_ct 为空串
ALTER TABLE connections ADD COLUMN key_id TEXT REFERENCES ssh_keys (id);
CREATE INDEX connections_key_id ON connections (key_id);

-- 网页签发的 API token：只存 SHA-256，明文只在签发时返回一次
CREATE TABLE api_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE UNIQUE INDEX api_tokens_active_name ON api_tokens (name) WHERE revoked_at IS NULL;
