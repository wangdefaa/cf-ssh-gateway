-- 网关自己当 OAuth 授权服务器（给 claude.ai 自定义连接器用）。
-- 授权记录：管理员在授权页批准一次就有一条。范围三列和 api_tokens 一样（见 0004）：
-- connections 为 NULL 表示全部机器，JSON 数组表示只能访问列出的机器，[] 表示一台都不能访问。
-- activated_at：授权码换到令牌的时间，NULL 表示批准了但还没换；expires_at：毫秒时间戳，NULL 表示永不过期。
-- revoked_reason：admin（管理员吊销）、code-reuse（授权码被用了第二次）、code-failed（授权码校验没过）、refresh-reuse（旧刷新令牌被重用）
CREATE TABLE oauth_grants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  resource TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  activated_at INTEGER,
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER,
  revoked_reason TEXT,
  connections TEXT,
  command_whitelist TEXT NOT NULL DEFAULT '[]',
  command_blacklist TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX oauth_grants_active_name ON oauth_grants (name) WHERE revoked_at IS NULL;

-- 授权码：只存 SHA-256，60 秒有效，只能用一次，绑定客户端、回调地址、资源和 PKCE 的 code_challenge
CREATE TABLE oauth_codes (
  code_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants (id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  resource TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX oauth_codes_grant ON oauth_codes (grant_id);

-- 访问令牌（cfo_）和刷新令牌（cfr_）：只存 SHA-256。
-- 刷新令牌每用一次换一个新的，used_at 记下换掉的时间；已经换掉的再被拿来用，整条授权吊销
CREATE TABLE oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants (id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX oauth_tokens_grant ON oauth_tokens (grant_id);
