-- 网关设置（键值）。目前有审计保留期限和上次清理的结果
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);
-- 审计页按机器筛选、计数、翻页时走这个索引，不扫全表
CREATE INDEX audit_conn_top ON audit (connection, id) WHERE parent_id IS NULL;
