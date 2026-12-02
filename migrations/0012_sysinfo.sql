-- 机器的系统和架构（管理员测试连接时读取，只用于在网页上显示）：
-- JSON {"os": {"id", "idLike", "name", "version", "pretty"} | null, "arch": "x86_64" | null, "archNote"?, "at": 毫秒}
-- NULL 是还没读过。改这一列不动 updated_at（缓存的连接按 updated_at 判断是否失效）
ALTER TABLE connections ADD COLUMN sysinfo TEXT;
