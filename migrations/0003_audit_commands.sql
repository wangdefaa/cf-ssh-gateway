-- 终端里输入的命令逐条记成审计子记录（action=shell.cmd），parent_id 指向终端会话那一行
ALTER TABLE audit ADD COLUMN parent_id INTEGER;
CREATE INDEX audit_parent ON audit (parent_id) WHERE parent_id IS NOT NULL;
CREATE INDEX audit_top ON audit (id) WHERE parent_id IS NULL;
