package __PKG__;

/** 原生核心入口（方法由 JNI_OnLoad 动态注册，类名与方法名在加固时随机） */
final class N {
    static volatile boolean ok;

    /** 业务 DEX 密钥：k(sha256(种子), 证书哈希, 本 ABI 包装值, 混入模式) */
    static native byte[] k(byte[] seedHash, byte[] cert, byte[] wrap, int mode);

    /** 原生环境检测：1 调试器 2 注入映射 4 Frida 线程 8 libc inline hook */
    static native int e();

    /** SQLite 透明加密：接管系统 SQLite 的默认 VFS，先把已有明文库转成密文；返回转换数，负数表示未能接管 */
    static native int d(byte[] key, String prefixes, String dbDir);

    /** 防内存 dump：抹掉 ART 内存里校验和匹配的业务 DEX 副本的头部特征，返回处理的副本数 */
    static native int w(int[] checksums);

    /** DEX 函数抽取：交出抽取表并 hook ART 的 LoadMethod；1 = 已接管（类加载时按需写回），≤0 = 未接管（调用方须在加载前全部写回） */
    static native int x(byte[] table);

    /** 代码虚拟化：载入虚拟化字节码与常量池，返回方法数（≤0 失败） */
    static native int y(byte[] blob);

    /** 代码虚拟化：给业务加载器里的解释器入口类注册 i(方法号, this, 参数)，0 = 成功 */
    static native int r(Class<?> c);

    /** 应用 SO 防 Hook：内存里 .text 与加壳时记录的哈希比对，返回第一个不符的序号（1 起），0 = 一致 */
    static native int t(byte[] spec);

    /** 防变速：out[0..2] 系统调用直接读的 REALTIME / MONOTONIC / BOOTTIME，out[3..5] 经 libc 读的同三种（纳秒，取不到为 -1） */
    static native int c(long[] out);

    /** 原生层回调：延迟模式下第一次打开数据库时取 Keystore 保护的数据库密钥（此时应用 Context 已就绪） */
    static byte[] dk() {
        try {
            return L.dbKey(L.appInfo);
        } catch (Throwable e) {
            G.dbg("sqlite key fail " + e);
            return null;
        }
    }

    /** React Native 包加密：登记内存里的明文包（plain 为 null 时只重新接管），接管已加载应用库的 AAsset 读取；返回本次改写的导入项数，负数失败 */
    static native int g(byte[] plain, String name);

    /** Unity IL2CPP 元数据：交出密钥（ek ‖ mk，64 字节），接管应用库的 dlopen / open；返回改写的导入项数，负数失败 */
    static native int u(byte[] key);

    /** 原生库的 ABI */
    static native String a();
}
