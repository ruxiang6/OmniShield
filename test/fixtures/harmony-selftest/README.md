# 鸿蒙加固正确性自检样本

`Cases.ets`（纯逻辑用例：类继承 / 抽象类 / 泛型 / 静态成员 / 闭包 / switch / 枚举 / 带标签循环 / 位运算 / 异常 / JSON / 正则 / Map / Set / 排序 / 格式化 / 字符串 / 可选链 / async-await / Promise.all / reject）
和 `SelfTest.ets`（页面：@Component / @Prop / @State / @Builder / ForEach + HAR 库调用 + 原生模块调用 + Preferences + 关系型数据库 + 数据库落盘检查）。

用法：放进任意 Stage 模型工程的 entry 模块（`src/main/ets/selftest/Cases.ets`、`src/main/ets/pages/SelfTest.ets`），
把 `pages/SelfTest` 加进 main_pages.json 并让 EntryAbility 先加载它；工程需带 `bankkit` HAR 与 `libentry.so` 原生模块（不需要时删掉对应两行）。
原版与加固版在设备上运行后，用 `uitest dumpLayout` 取 id 为 `selftestSummary` 的文字比对：除 `diskcheck`（原版 plain、加固版 enc）外必须完全一致。

2026-12-07 实测（HarmonyOS 6.0.2 模拟器，API 10 与 API 12 两种兼容版本）：26 项中 25 项完全一致，diskcheck 按预期由 plain 变为 enc。
