-- exec 输出留存的标记（设置页开启后才写）：输出本身加密存在 R2 的 exec/ 下，这里只记有没有存上。
-- NULL：没开留存或不是 exec；saved：已保存；truncated：超过上限，只保存了开头和结尾；
-- empty：命令没有输出，不占对象；failed：保存失败（命令本身照常执行）。
-- 不建索引：每多一个索引，每写一条审计就多写一行
ALTER TABLE audit ADD COLUMN exec_output TEXT;
