-- 网页签发的 API token 的使用范围。
-- connections：NULL 表示全部机器；JSON 数组表示只能访问列出的机器，[] 表示一台都不能访问
ALTER TABLE api_tokens ADD COLUMN connections TEXT;
-- token 自己的命令白名单 / 黑名单（JSON 数组，每项一条 JavaScript 正则），和机器的名单同时生效
ALTER TABLE api_tokens ADD COLUMN command_whitelist TEXT NOT NULL DEFAULT '[]';
ALTER TABLE api_tokens ADD COLUMN command_blacklist TEXT NOT NULL DEFAULT '[]';
