-- 跳板：按顺序经过的机器名，JSON 数组，[] 是直连
ALTER TABLE connections ADD COLUMN jump_hosts TEXT NOT NULL DEFAULT '[]';
-- 提权：是否允许 exec 用 sudo / su，目标用户（NULL 是 root）
ALTER TABLE connections ADD COLUMN privilege_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN sudo_user TEXT;
ALTER TABLE connections ADD COLUMN su_user TEXT;
-- sudo / su 密码的密文（JSON {sudoPassword?, suPassword?}），附加数据绑定机器名、host、port、username；没有时为 NULL
ALTER TABLE connections ADD COLUMN priv_iv TEXT;
ALTER TABLE connections ADD COLUMN priv_ct TEXT;
-- 只用于显示「已保存密码」，列表不必逐台解密
ALTER TABLE connections ADD COLUMN sudo_pw_set INTEGER NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN su_pw_set INTEGER NOT NULL DEFAULT 0;
