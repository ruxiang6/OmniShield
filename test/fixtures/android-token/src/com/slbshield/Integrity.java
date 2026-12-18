package com.slbshield;

/**
 * 应用完整性令牌 · 占位实现：用 implementation 引入 slb-integrity-api.jar（不要用 compileOnly，否则未加固的包里缺这个类）。
 * 未加固时 available() 为 false、token() 为 null、headers() 为空表；加固时整个类替换为真实实现。
 * 开了 R8 / ProGuard 时保留：-keep class com.slbshield.Integrity { *; }
 * 业务用法：Map<String, String> h = Integrity.headers("POST", url, body); 逐个加到请求头
 */
public final class Integrity {
    public static final String HEADER_TOKEN = "X-SLB-Integrity";
    public static final String HEADER_SIG = "X-SLB-Integrity-Sig";

    private Integrity() {
    }

    /** 加固版本里为 true（占位版本为 false） */
    public static boolean available() {
        return false;
    }

    /** 当前令牌（不阻塞，快过期时后台刷新）；还没有可用令牌时返回 null */
    public static String token() {
        return null;
    }

    /** 给一个请求生成请求头（令牌 + 请求签名）；没有令牌时返回空表（不在主线程上最多等 5 秒取令牌） */
    public static java.util.Map<String, String> headers(String method, String url, byte[] body) {
        return new java.util.LinkedHashMap<String, String>();
    }
}
