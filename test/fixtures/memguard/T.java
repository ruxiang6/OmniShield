import com.slbshield.mem.Safe;

/** 关键数值内存保护：Java 版单元测试（反射改字段模拟内存修改） */
public class T {
    static int fired = 0;

    static void setField(Object o, String name, long v) throws Exception {
        java.lang.reflect.Field f = Class.forName("com.slbshield.mem.Safe$Box").getDeclaredField(name);
        f.setAccessible(true);
        f.setLong(o, v);
    }

    static long getField(Object o, String name) throws Exception {
        java.lang.reflect.Field f = Class.forName("com.slbshield.mem.Safe$Box").getDeclaredField(name);
        f.setAccessible(true);
        return f.getLong(o);
    }

    public static void main(String[] a) throws Exception {
        Safe.onTamper(w -> fired++);
        int bad = 0;
        java.util.Random r = new java.util.Random(7);
        Safe.Int si = new Safe.Int(0);
        Safe.Long sl = new Safe.Long(0);
        Safe.Float sf = new Safe.Float(0);
        Safe.Double sd = new Safe.Double(0);
        int pi = 0;
        long pl = 0;
        float pf = 0;
        double pd = 0;
        for (int i = 0; i < 10000; i++) {
            int x = r.nextInt();
            pi += x; si.add(x);
            pl += (long) x * 977; sl.add((long) x * 977);
            pf += x / 7.0f; sf.add(x / 7.0f);
            pd += x / 3.0; sd.add(x / 3.0);
        }
        if (pi != si.get() || pl != sl.get() || pf != sf.get() || pd != sd.get() || fired != 0) bad |= 1;
        Safe.Int x = new Safe.Int(123456789), y = new Safe.Int(123456789);
        if (getField(x, "c") == getField(y, "c")) bad |= 2;
        // 改诱饵（修改器搜到的明文）
        setField(x, "decoy", 999);
        if (x.get() != 123456789 || fired != 1) bad |= 4;
        // 改密文：校验不符 → 恢复
        setField(x, "c", getField(x, "c") ^ 0x10);
        if (x.get() != 123456789 || fired != 2) bad |= 8;
        x.set(5);
        if (x.get() != 5 || fired != 2) bad |= 16;
        // 关掉诱饵：堆里不留明文
        Safe.honeypot(false);
        Safe.Int z = new Safe.Int(42);
        if (getField(z, "decoy") != 0 || z.get() != 42) bad |= 32;
        System.out.println("RESULT " + bad + " fired=" + fired);
        System.exit(bad);
    }
}
