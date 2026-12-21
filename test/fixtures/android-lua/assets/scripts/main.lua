-- 主脚本：用到 util（分块读）、data（seek 读）、bc（预编译字节码）
local util = require("util")
local data = require("data")
local bc = require("bc")
local s = 0
for i = 1, 100 do s = s + util.square(i) end
return string.format("main=%d util=%s data=%d bc=%s secret=%s", s, util.name, data.total(), bc.hello("lua"), data.secret)
