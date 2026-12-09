package __PKG__;

/** SLB-Shield 代码虚拟化入口：被虚拟化的方法体换成对 i 的调用，由原生核心里的解释器执行（native 方法在壳加载时注册） */
public final class V {
    private V() {}

    public static native Object i(int id, Object self, Object[] args);
}
