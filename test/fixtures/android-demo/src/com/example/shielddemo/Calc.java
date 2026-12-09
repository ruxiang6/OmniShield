package com.example.shielddemo;

/** 代码虚拟化自检：覆盖各类指令（整数 / 长整数 / 浮点 / 数组 / switch / 字段 / 调用 / 字符串 / 递归 / 循环），结果加固前后必须一致 */
public class Calc {
    static int sCount;
    static long sAcc = 7L;
    static final String TAG = "VMP";
    int base;
    double ratio = 1.5;
    String name;

    Calc(int base, String name) {
        this.base = base;
        this.name = name;
    }

    static int fib(int n) {
        return n < 2 ? n : fib(n - 1) + fib(n - 2);
    }

    static long mix(long a, int b, double c, float d, boolean e, char f, byte g, short h) {
        long r = a * 31 + b;
        r ^= (long) (c * 1000);
        r += (long) d;
        if (e) r = r << 3 | r >>> 61;
        r += f + g + h;
        return r;
    }

    static int crc(byte[] data) {
        int c = 0xffffffff;
        for (int i = 0; i < data.length; i++) {
            c ^= data[i] & 0xff;
            for (int k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
        }
        return ~c;
    }

    static String grade(int s) {
        switch (s / 10) {
            case 10:
            case 9: return "A";
            case 8: return "B";
            case 7: return "C";
            default: return "D";
        }
    }

    static int sparse(int k) {
        switch (k) {
            case -5: return 1;
            case 100: return 2;
            case 100000: return 3;
            default: return 0;
        }
    }

    static String arrays() {
        int[] a = new int[5];
        long[] l = new long[3];
        float[] f = {1.5f, 2.25f};
        double[] d = new double[2];
        char[] cs = {'v', 'm'};
        boolean[] z = new boolean[2];
        short[] sh = {300, -2};
        String[] ss = new String[2];
        int[][] grid = new int[3][4];
        for (int i = 0; i < a.length; i++) a[i] = i * i;
        l[2] = Long.MAX_VALUE;
        d[1] = f[1] * 2;
        z[1] = true;
        ss[0] = "x";
        grid[2][3] = 9;
        StringBuilder sb = new StringBuilder();
        sb.append(a[4]).append(',').append(l[2]).append(',').append(f[0] + f[1]).append(',').append(d[1]).append(',').append(new String(cs)).append(z[1]).append(sh[0] + sh[1]).append(ss[0]).append(ss[1]).append(grid[2][3]).append(grid.length);
        return sb.toString();
    }

    static String math() {
        int i = Integer.MIN_VALUE;
        long l = Long.MIN_VALUE;
        double nan = Double.NaN;
        StringBuilder sb = new StringBuilder();
        sb.append(i / -1).append(';').append(i % -1).append(';').append(l / -1).append(';').append(-7 / 2).append(';').append(-7 % 2).append(';');
        sb.append(-7L / 2).append(';').append(-7L % 2).append(';').append(123456789012345L / 1000).append(';');
        sb.append((int) nan).append(';').append((long) 1e30).append(';').append((int) -1e30f).append(';').append((long) -2.9).append(';');
        sb.append((double) Long.MAX_VALUE).append(';').append((float) 123456789123L).append(';').append((char) 65601).append((byte) 200).append(';').append((short) 70000).append(';');
        sb.append(1 << 33).append(';').append(-1 >>> 28).append(';').append(-16 >> 2).append(';').append(1L << 65).append(';').append(-1L >>> 60).append(';');
        sb.append(Float.compare(1f, nan > 0 ? 1f : 2f)).append(';').append(0.1 + 0.2).append(';').append(10f / 3f).append(';').append(nan == nan).append(';').append(nan < 1).append(';');
        int x = 1000;
        x += 7; x -= 3; x *= 9; x /= 4; x %= 1000; x &= 0xff; x |= 0x100; x ^= 0x55;
        sb.append(x);
        return sb.toString();
    }

    String inst(int k) {
        base += k;
        ratio *= 2;
        sCount++;
        sAcc += base;
        return name + ":" + base + ":" + ratio + ":" + sCount + ":" + sAcc + ":" + TAG;
    }

    static Object pick(Object a, Object b) {
        if (a == b) return "same";
        if (a == null) return b;
        if (a instanceof String) return ((String) a).toUpperCase();
        return a;
    }

    static String objects() {
        Calc c = new Calc(10, "calc");
        String s1 = c.inst(5);
        String s2 = c.inst(-3);
        Object o = pick("abc", null);
        Object p = pick(null, Integer.valueOf(42));
        Object q = pick(c, c);
        java.util.ArrayList<String> list = new java.util.ArrayList<>();
        for (int i = 0; i < 300; i++) list.add("i" + i);   // 循环里大量局部引用
        int total = 0;
        for (String s : list) total += s.length();
        java.util.HashMap<String, Integer> m = new java.util.HashMap<>();
        m.put("k", 3);
        return s1 + "|" + s2 + "|" + o + p + q + "|" + total + "|" + m.get("k") + "|" + list.get(299) + "|" + c.getClass().getSimpleName();
    }

    static String npe(String s) {
        return s.trim();
    }

    static int boom(int a) {
        return 10 / a;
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

    public static String run() {
        StringBuilder sb = new StringBuilder();
        sb.append(fib(20)).append('#');
        sb.append(mix(123456789L, -42, 3.14159, 2.5f, true, 'Z', (byte) -3, (short) 1234)).append('#');
        sb.append(Integer.toHexString(crc("SLB-Shield VMP 自检".getBytes()))).append('#');
        sb.append(grade(95)).append(grade(100)).append(grade(81)).append(grade(70)).append(grade(3)).append('#');
        sb.append(sparse(-5)).append(sparse(100)).append(sparse(100000)).append(sparse(7)).append('#');
        sb.append(arrays()).append('#');
        sb.append(math()).append('#');
        sb.append(objects()).append('#');
        try {
            npe(null);
            sb.append("noNPE");
        } catch (NullPointerException e) {
            sb.append("NPE");
        }
        try {
            boom(0);
            sb.append("noAE");
        } catch (ArithmeticException e) {
            sb.append("AE");
        }
        sb.append('#').append(tries());
        return sb.toString();
    }

    public static void main(String[] a) {
        System.out.println(run());
    }
}
