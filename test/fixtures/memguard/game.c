/* 设备上的「游戏」：同一个数值分别存成普通 int 与 slb_i32（堆上），每 100 ms 读一次，把读到的值与回调次数写进日志。
 * 用模拟修改器（memscan）按数值搜索、全部改写后，看普通变量被改、安全类型不变并触发回调 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "slb_safe.h"

static volatile int fired = 0;
static void cb(const char *w) { (void)w; fired++; }

int main(int argc, char **argv) {
  int value = argc > 1 ? atoi(argv[1]) : 73914862;
  slb_safe_on_tamper(cb);
  volatile int *plain = (volatile int *)malloc(64);
  slb_i32 *safe = (slb_i32 *)malloc(sizeof(slb_i32));
  *plain = value;
  slb_i32_set(safe, value);
  printf("PID %d\n", getpid());
  fflush(stdout);
  for (;;) {
    int s = slb_i32_get(safe);
    printf("plain=%d safe=%d fired=%d\n", *plain, s, fired);
    fflush(stdout);
    usleep(100000);
  }
}
