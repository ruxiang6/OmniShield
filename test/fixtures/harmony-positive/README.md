# 鸿蒙防护正样本（test/harmony-positive.mjs 用）

- `gadgetsim.cpp`：原生测试库，名字含 gadget（maps 可见）；`start()` 起名为 gum-js-loop 的线程并监听 127.0.0.1:27042（复现 Frida 注入的三个痕迹）；`trace()` 让子进程 ptrace 附加本进程（HarmonyOS 应用沙箱禁止 ptrace，实测附加失败，调试器正样本无法在应用内构造）
- `Accel.ts`：把 Date.now 加速 2 倍（JS 层变速器的做法）
