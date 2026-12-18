package com.slbshield;

/**
 * 应用完整性令牌（加固时替换客户编译用的占位类）：经反射调用壳（壳类名每次加固随机）。
 * 业务用法：Map<String, String> h = Integrity.headers("POST", url, body); 逐个加到请求头
 */
public final class Integrity {
    public static final String HEADER_TOKEN = "X-SLB-Integrity";
    public static final String HEADER_SIG = "X-SLB-Integrity-Sig";
    static final String STUB = "__STUB__";
    private static volatile java.lang.reflect.Method mt, mh;

    private Integrity() {
    }

    private static void init() throws Exception {
        if (mh != null) return;
        Class<?> a = Class.forName(STUB);
        mt = a.getMethod("it");
        mh = a.getMethod("ih", String.class, String.class, byte[].class);
    }

    /** 加固版本里为 true（占位版本为 false） */
    public static boolean available() {
        try {
            init();
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    /** 当前令牌（不阻塞，快过期时后台刷新）；还没有可用令牌时返回 null */
    public static String token() {
        try {
            init();
            return (String) mt.invoke(null);
        } catch (Throwable e) {
            return null;
        }
    }

    /** 给一个请求生成请求头（令牌 + 请求签名）；没有令牌时返回空表（不在主线程上最多等 5 秒取令牌） */
    public static java.util.Map<String, String> headers(String method, String url, byte[] body) {
        java.util.Map<String, String> m = new java.util.LinkedHashMap<String, String>();
        try {
            init();
            String[] h = (String[]) mh.invoke(null, method, url, body);
            for (int i = 0; i + 1 < h.length; i += 2) m.put(h[i], h[i + 1]);
        } catch (Throwable ignored) {
        }
        return m;
    }
}
