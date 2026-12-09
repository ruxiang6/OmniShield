// 加壳测试用的「真实形态」原生库：C++ 静态初始化、libc++（静态）、导出 JNI 函数、库内自引用的导出函数、字符串常量
#include <jni.h>
#include <string>
#include <vector>
#include <cstdint>

static std::vector<uint32_t> g_table = [] {
  std::vector<uint32_t> v;
  for (uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    v.push_back(c);
  }
  return v;
}();

static const char *kSecret = "SO-SECRET-KEY-7f3a91";

extern "C" __attribute__((visibility("default"))) uint32_t slb_crc(const char *s, size_t n) {
  uint32_t c = 0xffffffffu;
  for (size_t i = 0; i < n; i++) c = g_table[(c ^ (uint8_t)s[i]) & 0xff] ^ (c >> 8);
  return c ^ 0xffffffffu;
}

extern "C" JNIEXPORT jstring JNICALL Java_com_example_shielddemo_MainActivity_soCompute(JNIEnv *env, jclass, jstring in) {
  const char *p = env->GetStringUTFChars(in, nullptr);
  std::string s(p);
  env->ReleaseStringUTFChars(in, p);
  s += "|";
  s += kSecret;
  uint32_t c = slb_crc(s.data(), s.size());
  char buf[64];
  int n = 0;
  const char *hex = "0123456789abcdef";
  for (int i = 7; i >= 0; i--) buf[n++] = hex[(c >> (i * 4)) & 15];
  buf[n] = 0;
  std::string out = std::string("SO_OK ") + buf + " len=" + std::to_string(s.size());
  return env->NewStringUTF(out.c_str());
}
