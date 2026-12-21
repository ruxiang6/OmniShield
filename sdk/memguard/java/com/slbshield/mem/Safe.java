package com.slbshield.mem;

/**
 * 关键数值内存保护（游戏招标 GM-091）：Java / Kotlin 版，与 sdk/memguard/c/slb_safe.h 同一原理。
 *
 *   Safe.Int gold = new Safe.Int(100);
 *   gold.add(50);
 *   int g = gold.get();
 *   Safe.onTamper(what -> { 上报 / 封号 / 退出 });
 *
 * 值与每个实例自己的随机密钥异或后存放（每次写入换密钥），GameGuardian 等按数值搜不到 Java 堆里的明文；
 * 校验值不符（密文 / 密钥被改）或明文诱饵被改（有人在用修改器）→ 回调；被改时恢复为最近一次合法值。
 * Safe.honeypot(false) 可关掉诱饵（堆里不留任何明文）。
 */
public final class Safe {
    public interface Listener {
        void onTamper(String what);
    }

    private static volatile Listener listener;
    private static volatile boolean bait = true;
    private static long seed = System.nanoTime() ^ 0x9E3779B97F4A7C15L;

    public static void onTamper(Listener l) {
        listener = l;
    }

    public static void honeypot(boolean on) {
        bait = on;
    }

    static synchronized long rand(Object o) {
        long z = (seed += 0x9E3779B97F4A7C15L) ^ System.nanoTime() ^ System.identityHashCode(o);
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        z ^= z >>> 31;
        return z == 0 ? 0x5DEECE66DL : z;
    }

    static long mix(long c, long k) {
        long z = c * 0xD6E8FEB86659FD93L ^ (k + 0x632BE59BD9B4E019L);
        z = (z ^ (z >>> 32)) * 0x9E3779B97F4A7C15L;
        return z ^ (z >>> 29);
    }

    static void fire(String what) {
        Listener l = listener;
        if (l != null) {
            try {
                l.onTamper(what);
            } catch (Throwable ignored) {
            }
        }
    }

    /** 64 位位模式存储 */
    static class Box {
        private long c, k, h, last, lk, decoy;
        private boolean hasDecoy;
        private final String what;

        Box(String what, long v) {
            this.what = what;
            put(v);
        }

        final synchronized void put(long v) {
            k = rand(this);
            c = v ^ k;
            h = mix(c, k);
            lk = rand(this);
            last = v ^ lk;
            hasDecoy = bait;
            decoy = hasDecoy ? v : 0;
        }

        final synchronized long take() {
            if (mix(c, k) != h) {
                fire(what);
                long v = last ^ lk;
                put(v);
                return v;
            }
            long v = c ^ k;
            if (hasDecoy && decoy != v) {
                fire(what);
                decoy = v;
            }
            return v;
        }
    }

    public static final class Int extends Box {
        public Int(int v) { super("int", v & 0xffffffffL); }
        public int get() { return (int) take(); }
        public void set(int v) { put(v & 0xffffffffL); }
        public int add(int d) { int v = get() + d; set(v); return v; }
        @Override public String toString() { return Integer.toString(get()); }
    }

    public static final class Long extends Box {
        public Long(long v) { super("long", v); }
        public long get() { return take(); }
        public void set(long v) { put(v); }
        public long add(long d) { long v = get() + d; set(v); return v; }
        @Override public String toString() { return java.lang.Long.toString(get()); }
    }

    public static final class Float extends Box {
        public Float(float v) { super("float", java.lang.Float.floatToRawIntBits(v) & 0xffffffffL); }
        public float get() { return java.lang.Float.intBitsToFloat((int) take()); }
        public void set(float v) { put(java.lang.Float.floatToRawIntBits(v) & 0xffffffffL); }
        public float add(float d) { float v = get() + d; set(v); return v; }
        @Override public String toString() { return java.lang.Float.toString(get()); }
    }

    public static final class Double extends Box {
        public Double(double v) { super("double", java.lang.Double.doubleToRawLongBits(v)); }
        public double get() { return java.lang.Double.longBitsToDouble(take()); }
        public void set(double v) { put(java.lang.Double.doubleToRawLongBits(v)); }
        public double add(double d) { double v = get() + d; set(v); return v; }
        @Override public String toString() { return java.lang.Double.toString(get()); }
    }

    private Safe() {
    }
}
