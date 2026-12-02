-- 网页签发的令牌：有效期和使用次数上限。
-- expires_at：毫秒时间戳，NULL 表示永不过期；max_uses：NULL 表示不限；
-- use_count：已用次数，每次机器操作（会先写审计 started 的那些）在写审计之前用条件 UPDATE 原子地加一
ALTER TABLE api_tokens ADD COLUMN expires_at INTEGER;
ALTER TABLE api_tokens ADD COLUMN max_uses INTEGER;
ALTER TABLE api_tokens ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0;
