// 测试用：在应用进程里复现 Frida 注入的三个痕迹（只用于 test/harmony-positive.mjs）
//   1. 加载的库文件名含 gadget（/proc/self/maps 可见）
//   2. 线程名 gum-js-loop（Frida 注入后在目标进程里起的线程）
//   3. 本机 27042 端口监听（frida-server 默认端口）
#include "napi/native_api.h"
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <signal.h>

static void *loop(void *) {
  pthread_setname_np(pthread_self(), "gum-js-loop");
  int s = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(27042);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (s >= 0 && bind(s, (sockaddr *)&a, sizeof(a)) == 0) listen(s, 1);
  for (;;) sleep(60);
  return nullptr;
}

// 4. 调试器：子进程 ptrace 附加到本进程（TracerPid 变为子进程号），与调试器附加的效果相同
static int g_tracer = 0;
static napi_value Trace(napi_env env, napi_callback_info) {
  if (!g_tracer) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    pid_t parent = getpid();
    pid_t c = fork();
    if (c == 0) {
      if (ptrace(PTRACE_SEIZE, parent, 0, 0) != 0) _exit(1);
      for (;;) pause();
    }
    g_tracer = c > 0 ? c : -1;
  }
  napi_value r;
  napi_create_int32(env, g_tracer, &r);
  return r;
}

static napi_value Start(napi_env env, napi_callback_info) {
  static bool started = false;
  if (!started) {
    started = true;
    pthread_t t;
    pthread_create(&t, nullptr, loop, nullptr);
    pthread_detach(t);
  }
  napi_value r;
  napi_get_boolean(env, true, &r);
  return r;
}

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
  napi_property_descriptor d[] = {{"start", nullptr, Start, nullptr, nullptr, nullptr, napi_default, nullptr}, {"trace", nullptr, Trace, nullptr, nullptr, nullptr, napi_default, nullptr}};
  napi_define_properties(env, exports, 2, d);
  return exports;
}
EXTERN_C_END

static napi_module m = {1, 0, nullptr, Init, "gadgetsim", nullptr, {0}};
extern "C" __attribute__((constructor)) void RegisterGadgetsim(void) { napi_module_register(&m); }
