-- 机器经哪个 Workers VPC 网络连接：值是 wrangler.jsonc 里 vpc_networks 的绑定名（VPC、VPC_HOME…），
-- NULL 表示直连公网。只对第一跳生效：经跳板的机器由第一台跳板决定，自己不能再设
ALTER TABLE connections ADD COLUMN network TEXT;
