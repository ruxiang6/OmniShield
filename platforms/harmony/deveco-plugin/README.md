# OmniShield DevEco Studio 插件（H-05）

在 DevEco Studio 里一键调用 OmniShield。插件本身只是外壳，加固全部由本机的 `shield.mjs` 完成。

- **工具 → OmniShield → OmniShield 加固当前工程**：对当前鸿蒙工程做源码级加固。工程会先复制一份再处理，不改原工程。
- **项目视图里右键 .hap / .hsp / .app → OmniShield 加固此安装包**：做安全检测和重签名。
- **工具 → OmniShield → OmniShield 设置**：设置 `shield.mjs` 和 node 的路径。也可以用环境变量 `OMNISHIELD_HOME` 指定 OmniShield 目录。没设置 node 时，依次找 Homebrew 目录、PATH，最后用 DevEco 自带的 node。
- 加固输出显示在运行窗口里，结束后弹通知。
- **CI 无界面命令**：`devecostudio omnishield [--shield shield.mjs] <工程 | 安装包> [harden 参数]`，退出码就是加固结果。

## 编译与安装

```sh
sh build.sh            # 用 DevEco 自带 JDK 和平台 jar 编译，不需要 Gradle → out/omnishield-deveco.jar
```

安装方法：DevEco Studio → 设置 → 插件 → ⚙ → 从磁盘安装插件 → 选 `out/omnishield-deveco.jar`，然后重启。

回归测试：`node test/deveco-plugin.mjs`。它会在隔离的 DevEco 实例里加载插件，确认菜单项已注册，并在 DevEco 进程里跑一次加固。

已在 DevEco Studio 6.0.2（构建号 243）上验证。
