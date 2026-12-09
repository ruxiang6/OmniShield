package com.example.paysdk.internal;

/** SDK 代码虚拟化自检：覆盖 JVM 栈指令的各种形态（dup_x1 / swap / 宽值 / boolean[] 与 byte[] / 两种 switch / 字符串 switch / 私有与 super 调用 / 异常） */
public class Calc extends Base {
    private int count;
    private long total;
    static int hits;
    private final String name;

    public Calc(String n) { name = n; }

    public int next() { return count++; }

    public long add(long v) { return total += v; }

    private static int fib(int n) {
        int a = 0, b = 1;
        for (int i = 0; i < n; i++) { int t = a + b; a = b; b = t; }
        return a;
    }

    static long mix(long x, int s, double d, float f) {
        long r = (x << s) ^ (x >>> 3) ^ (x >> 1);
        r += (long) (d * 1000) - (long) f;
        r = r * 31 + (r % 7) - (r / 3);
        return r;
    }

    static String arrays() {
        boolean[] z = new boolean[3];
        byte[] b = {1, -2, 3};
        char[] c = {'x', 'y'};
        short[] s = new short[2];
        long[] j = new long[2];
        double[] d = {1.5, 2.25};
        z[1] = true;
        b[2] = (byte) (b[1] * 7);
        s[0] = (short) 40000;
        j[1] = Long.MIN_VALUE + 5;
        int[][] m = new int[2][3];
        m[1][2] = 9;
        Object[] o = {"a", 1, null};
        return z[0] + "," + z[1] + "," + b[2] + "," + c[1] + "," + s[0] + "," + j[1] + "," + (d[0] + d[1]) + "," + m[1][2] + "," + o.length + "," + (o[2] == null);
    }

    static String sw(int k, String w) {
        String r;
        switch (k) {
            case 1: r = "one"; break;
            case 2: r = "two"; break;
            case 3: r = "three"; break;
            default: r = "many";
        }
        switch (k * 1000) {
            case 1000: r += "K"; break;
            case 500000: r += "H"; break;
            default: r += "-";
        }
        switch (w) {
            case "alpha": r += "A"; break;
            case "beta": r += "B"; break;
            default: r += "?";
        }
        return r;
    }

    static String text(byte[] raw) {
        String s = new String(raw, java.nio.charset.Charset.forName("UTF-8"));
        StringBuilder sb = new StringBuilder();
        for (int i = s.length() - 1; i >= 0; i--) sb.append(s.charAt(i));
        Object o = sb;
        if (o instanceof CharSequence) sb.append(((CharSequence) o).length());
        return sb.toString() + s.substring(1, 3).toUpperCase();
    }

    private String who() { return "calc:" + name; }

    @Override
    public String tag() { return super.tag() + "/" + who(); }

    static int boom(int x) {
        if (x < 0) throw new IllegalStateException("neg " + x);
        return 100 / x;
    }

    static int swap(int a, int b) {
        int[] arr = {a, b};
        int t;
        arr[0] = t = arr[1] + 1;
        return arr[0] * 10 + t + arr[1];
    }

    static final Object LOCK = new Object();
    static int counter;

    static synchronized int bump(int k) {
        counter += k;
        return counter;
    }

    static String tries() {
        counter = 0; // 同上：同一进程里再次运行时结果保持确定
        StringBuilder sb = new StringBuilder();
        int[] arr = new int[2];
        for (int i = 0; i < 4; i++) {
            try {
                arr[i] = 10 / (2 - i);
                sb.append('a').append(arr[i]);
            } catch (ArithmeticException e) {
                sb.append("/0");
            } catch (ArrayIndexOutOfBoundsException e) {
                sb.append("oob");
            } finally {
                sb.append(';');
            }
        }
        try {
            try {
                Object o = "str";
                Integer bad = (Integer) o;
                sb.append(bad);
            } catch (IllegalStateException e) {
                sb.append("wrong");
            }
        } catch (ClassCastException e) {
            sb.append("CCE");
        }
        try {
            throw new IllegalArgumentException("my-" + arr.length);
        } catch (RuntimeException e) {
            sb.append(e.getMessage());
        }
        synchronized (LOCK) {
            sb.append(bump(5)).append(bump(2));
        }
        try {
            String s = null;
            sb.append(s.length());
        } catch (Exception e) {
            sb.append(e instanceof NullPointerException ? "npe" : "other");
        }
        try {
            sb.append(Integer.parseInt("12x"));
        } catch (NumberFormatException | IllegalStateException e) {
            sb.append("NFE");
        }
        int r = 0;
        try {
            r = nested(3);
        } catch (Throwable t) {
            r = -1;
        }
        return sb.append(r).toString();
    }

    static int nested(int n) {
        try {
            if (n == 0) throw new UnsupportedOperationException("bottom");
            return nested(n - 1) + 1;
        } catch (UnsupportedOperationException e) {
            return 100;
        }
    }

    public static String selfTest() {
        hits = 0; // 界面被系统重建时 selfTest 会在同一进程里再跑一次：先清零，结果才确定
        Calc c = new Calc("n1");
        c.next();
        int n2 = c.next();
        c.add(5);
        long tot = c.add(Long.MAX_VALUE / 2);
        hits += 3;
        String e1, e2;
        try { boom(-2); e1 = "no"; } catch (IllegalStateException ex) { e1 = ex.getMessage(); }
        try { boom(0); e2 = "no"; } catch (ArithmeticException ex) { e2 = "AE"; }
        return fib(40) + "|" + n2 + "|" + tot + "|" + hits + "|" + mix(0x123456789L, 5, 3.14159, 2.5f) + "|" + mix(-77, 63, -1e10, Float.NaN) + "|" + arrays() + "|"
                + sw(2, "beta") + sw(1, "alpha") + sw(500, "zz") + "|" + text("héllo世界".getBytes(java.nio.charset.Charset.forName("UTF-8"))) + "|" + c.tag() + "|" + e1 + "|" + e2 + "|" + boom(7) + "|" + swap(3, 4) + "|" + tries();
    }
}
