-- 网页终端录像的标记（设置页开启后才写）：录像本身加密存在 R2 的 rec/ 下，这里只记有没有录上。
-- NULL：没开录像、不是终端记录，或者终端还没有任何输出就结束了；recording：正在录（网关中途重启会停在这个值）；
-- saved：录好了；truncated：超过上限，后面没录；failed：写失败（终端本身照常）。
-- 不建索引：每多一个索引，每写一条审计就多写一行
ALTER TABLE audit ADD COLUMN recording TEXT;
