-- 任务（action = 'run'）：令牌在同一台机器上的多步操作挂在一条 run 记录下面，步骤的 parent_id 指向它（见 src/run.ts）。
-- 不加列：目的写在 detail，结束时的汇总写在 outcome，时长写在 duration_ms。
-- 只给任务记录建一个部分索引：总览按时间找窗口里的任务、定时任务找没收尾的任务时不用扫全部顶层记录。
-- 部分索引只在写入任务记录时多写一行，普通审计不受影响
CREATE INDEX audit_run ON audit (ts) WHERE action = 'run' AND parent_id IS NULL;
