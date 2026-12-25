/* macOS 原生测试程序：运行约 12 秒（每秒一次心跳），正常结束打印 DONE */
#include <stdio.h>
#include <unistd.h>
int main(void) { printf("START\n"); fflush(stdout); for (int i = 0; i < 12; i++) { sleep(1); printf("TICK %d\n", i); fflush(stdout); } printf("DONE\n"); return 0; }
