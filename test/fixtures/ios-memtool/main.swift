// 内存修改器检测测试应用：运行约 12 秒（每秒一次心跳），正常结束打印 DONE；被防护判定为修改器并按「退出」处置时看不到 DONE
import Foundation
// @@START@@
print("START"); fflush(stdout)
for i in 0..<12 { Thread.sleep(forTimeInterval: 1); print("TICK \(i)"); fflush(stdout) }
print("DONE"); fflush(stdout)
