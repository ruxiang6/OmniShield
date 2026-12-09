/* 最小 JNI 库：不依赖 libc，用于验证加固后 SO 能被 System.loadLibrary 正常加载 */
typedef int jint;
typedef void *JNIEnv, *jclass, *JavaVM;
__attribute__((visibility("default"))) jint JNI_OnLoad(JavaVM *vm, void *reserved) { return 0x00010006; }
__attribute__((visibility("default"))) jint Java_com_example_shielddemo_MainActivity_nativeValue(JNIEnv *env, jclass cls) { return 4242; }
