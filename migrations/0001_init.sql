-- 连接配置：凭据只存 AES-256-GCM 密文（主密钥在 Worker Secret MASTER_KEY）
CREATE TABLE connections (
  name TEXT PRIMARY KEY,
  host TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  username TEXT NOT NULL,
  auth_type TEXT NOT NULL CHECK (auth_type IN ('password', 'key')),
  secret_iv TEXT NOT NULL,
  secret_ct TEXT NOT NULL,
  grp TEXT,
  tags TEXT NOT NULL DEFAULT '[]',
  pty INTEGER,
  command_whitelist TEXT NOT NULL DEFAULT '[]',
  command_blacklist TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);

-- 已登记的主机公钥（相当于 known_hosts），按 host:port + 公钥类型唯一
CREATE TABLE known_hosts (
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  key_type TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  added_at INTEGER NOT NULL,
  added_by TEXT NOT NULL,
  PRIMARY KEY (host, port, key_type)
);

-- 审计日志
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  connection TEXT,
  detail TEXT,
  outcome TEXT,
  duration_ms INTEGER
);
CREATE INDEX audit_ts ON audit (ts);
