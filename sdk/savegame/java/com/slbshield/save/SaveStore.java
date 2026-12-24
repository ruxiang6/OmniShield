package com.slbshield.save;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * 本地存档加密与防回滚（游戏招标 GM-074）——与 C 版 slb_save.h、Unity / C# 版 SlbSave 格式完全一致，互相能读。
 *
 * <pre>
 * SaveStore st = new SaveStore(new File(ctx.getFilesDir(), "saves"), appKey, androidId);
 * st.useMirror(ctx);                               // 台账代数镜像放 SharedPreferences（不调用则可 useMirror(File) 指定另一个目录里的文件）
 * st.write("slot1", bytes);                        // 原子写：临时文件 + 改名
 * SaveStore.Result r = st.read("slot1");           // r.status == SaveStore.OK 时 r.data 是存档内容
 * st.onViolation((slot, status) -> { 上报 / 处罚 }); // 篡改 / 回档 / 台账被动
 * </pre>
 * 原理、文件格式与限制见 sdk/savegame/README.md（与 slb_save.h 头部注释相同）。
 * 纯 Java，不依赖 Android；useMirror(Object context) 通过反射调用 getSharedPreferences，JVM 上也能编译运行。
 */
public final class SaveStore {
    public static final int OK = 0, MISSING = 1, TAMPERED = 2, ROLLBACK = 3, LEDGER_TAMPERED = 4, IO = 5;
    private static final int MAX_SLOTS = 256;
    private static final String[] NAMES = {"OK", "MISSING", "TAMPERED", "ROLLBACK", "LEDGER_TAMPERED", "IO"};

    public interface ViolationListener { void onViolation(String slot, int status); }
    /** 服务端计数器（可选）：min 返回服务端记录的最小计数器（不知道返回 0）；commit 在写入成功后调用 */
    public interface CounterSource { long min(String slot); void commit(String slot, long counter); }

    public static final class Result {
        public final int status;
        public final byte[] data;
        Result(int s, byte[] d) { status = s; data = d; }
        public String statusName() { return name(status); }
    }

    private final File dir;
    private final byte[] kenc, kmac;
    private File mirrorFile;
    private Object prefs; // android.content.SharedPreferences
    private ViolationListener listener;
    private CounterSource counters;
    private final SecureRandom rnd = new SecureRandom();

    public SaveStore(File dir, byte[] appKey, String deviceId) {
        if (appKey == null || appKey.length < 16) throw new IllegalArgumentException("appKey 至少 16 字节");
        this.dir = dir;
        dir.mkdirs();
        byte[] m = hmac(appKey, cat("slbsave-v1|".getBytes(StandardCharsets.UTF_8), (deviceId == null ? "" : deviceId).getBytes(StandardCharsets.UTF_8)));
        kenc = hmac(m, "enc".getBytes(StandardCharsets.UTF_8));
        kmac = hmac(m, "mac".getBytes(StandardCharsets.UTF_8));
        java.util.Arrays.fill(m, (byte) 0);
    }

    public static String name(int s) { return s >= 0 && s < NAMES.length ? NAMES[s] : "IO"; }
    public SaveStore useMirror(File f) { mirrorFile = f; prefs = null; return this; }
    /** Android：镜像放 SharedPreferences("slbsave")（加固时本地数据加密开启则这份也是密文） */
    public SaveStore useMirror(Object context) {
        try {
            prefs = context.getClass().getMethod("getSharedPreferences", String.class, int.class).invoke(context, "slbsave", 0);
            mirrorFile = null;
        } catch (Exception e) {
            throw new IllegalArgumentException("不是 Android Context", e);
        }
        return this;
    }
    public SaveStore onViolation(ViolationListener l) { listener = l; return this; }
    public SaveStore setCounterSource(CounterSource c) { counters = c; return this; }

    // ── 对外接口 ─────────────────────────────────────────
    public synchronized int write(String slot, byte[] data) {
        if (!slotOk(slot) || data.length > (64 << 20)) return IO;
        Ledger L = new Ledger();
        int lc = ledgerCheck(L);
        if (lc == LEDGER_TAMPERED) L = new Ledger();
        byte[] id = slotId(slot);
        String key = hex(id);
        Long prev = L.cnt.get(key); // 不用 getOrDefault：Android API 24 以下没有
        long counter = (prev == null ? 0L : prev) + 1;
        if (counters != null) { long m = counters.min(slot); if (m >= counter) counter = m + 1; }
        byte[] b = new byte[44 + data.length + 32];
        b[0] = 'S'; b[1] = 'L'; b[2] = 'B'; b[3] = 'S'; b[4] = 1;
        System.arraycopy(id, 0, b, 8, 8);
        put64(b, 16, counter);
        byte[] nonce = new byte[16];
        rnd.nextBytes(nonce);
        System.arraycopy(nonce, 0, b, 24, 16);
        put32(b, 40, data.length);
        System.arraycopy(data, 0, b, 44, data.length);
        xor(nonce, b, 44, data.length);
        System.arraycopy(hmac(kmac, java.util.Arrays.copyOf(b, 44 + data.length)), 0, b, 44 + data.length, 32);
        if (!store(new File(dir, slot), b)) return IO;
        L.cnt.put(key, counter);
        L.gen++;
        long mg = mirrorLoad();
        if (L.gen <= mg) L.gen = mg + 1;
        if (!ledgerSave(L)) return IO;
        mirrorSave(L.gen);
        if (counters != null) counters.commit(slot, counter);
        return OK;
    }

    public synchronized Result read(String slot) {
        if (!slotOk(slot)) return new Result(IO, null);
        byte[] b = load(new File(dir, slot));
        if (b == null) return new Result(MISSING, null);
        byte[] id = slotId(slot);
        int s = OK;
        int n = b.length;
        if (n < 76 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'S' || b[4] != 1 || (get32(b, 40) & 0xffffffffL) != n - 76) s = TAMPERED;
        if (s == OK) {
            byte[] t = hmac(kmac, java.util.Arrays.copyOf(b, n - 32));
            if (!MessageDigest.isEqual(t, java.util.Arrays.copyOfRange(b, n - 32, n)) || !java.util.Arrays.equals(id, java.util.Arrays.copyOfRange(b, 8, 16))) s = TAMPERED;
        }
        long counter = s == OK ? get64(b, 16) : 0;
        if (s == OK) {
            Ledger L = new Ledger();
            int lc = ledgerCheck(L);
            String key = hex(id);
            Long have = L.cnt.get(key);
            if (lc != OK) s = lc;
            else if (have != null && Long.compareUnsigned(counter, have) < 0) s = ROLLBACK;
            else if (counters != null && Long.compareUnsigned(counter, counters.min(slot)) < 0) s = ROLLBACK;
            else if (have == null || Long.compareUnsigned(counter, have) > 0) {
                if (have != null || L.cnt.size() < MAX_SLOTS) {
                    L.cnt.put(key, counter);
                    L.gen = Math.max(L.gen, mirrorLoad()) + 1;
                    if (ledgerSave(L)) mirrorSave(L.gen);
                }
            }
        }
        byte[] data = null;
        if (s == OK) {
            data = java.util.Arrays.copyOfRange(b, 44, n - 32);
            xor(java.util.Arrays.copyOfRange(b, 24, 40), data, 0, data.length);
        }
        if (s != OK && listener != null) listener.onViolation(slot, s);
        return new Result(s, data);
    }

    // ── 台账 / 镜像 ─────────────────────────────────────
    private static final class Ledger { long gen; final Map<String, Long> cnt = new LinkedHashMap<>(); }

    /** 1 有效；0 不存在；-1 无效 */
    private int ledgerLoad(Ledger L) {
        byte[] b = load(new File(dir, ".slbsave.ledger"));
        if (b == null) return 0;
        int n = b.length;
        if (n < 52 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'L' || b[4] != 1) return -1;
        long cnt = get32(b, 16) & 0xffffffffL;
        if (cnt > MAX_SLOTS || n != 20 + cnt * 16 + 32) return -1;
        byte[] t = hmac(kmac, cat("ledger".getBytes(StandardCharsets.UTF_8), java.util.Arrays.copyOf(b, n - 32)));
        if (!MessageDigest.isEqual(t, java.util.Arrays.copyOfRange(b, n - 32, n))) return -1;
        L.gen = get64(b, 8);
        for (int i = 0; i < cnt; i++) L.cnt.put(hex(java.util.Arrays.copyOfRange(b, 20 + i * 16, 28 + i * 16)), get64(b, 28 + i * 16));
        return 1;
    }
    private boolean ledgerSave(Ledger L) {
        int cnt = L.cnt.size();
        byte[] b = new byte[20 + cnt * 16 + 32];
        b[0] = 'S'; b[1] = 'L'; b[2] = 'B'; b[3] = 'L'; b[4] = 1;
        put64(b, 8, L.gen);
        put32(b, 16, cnt);
        int i = 0;
        for (Map.Entry<String, Long> e : L.cnt.entrySet()) {
            System.arraycopy(unhex(e.getKey()), 0, b, 20 + i * 16, 8);
            put64(b, 28 + i * 16, e.getValue());
            i++;
        }
        System.arraycopy(hmac(kmac, cat("ledger".getBytes(StandardCharsets.UTF_8), java.util.Arrays.copyOf(b, b.length - 32))), 0, b, b.length - 32, 32);
        return store(new File(dir, ".slbsave.ledger"), b);
    }
    private boolean mirrorBad;
    private long mirrorLoad() {
        mirrorBad = false;
        byte[] b = null;
        if (prefs != null) {
            try {
                Object v = prefs.getClass().getMethod("getString", String.class, String.class).invoke(prefs, "m", null);
                if (v != null) b = unhex((String) v);
            } catch (Exception e) {
                mirrorBad = true;
                return 0;
            }
        } else if (mirrorFile != null) b = load(mirrorFile);
        if (b == null) return 0;
        if (b.length != 44 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'M') { mirrorBad = true; return 0; }
        byte[] t = hmac(kmac, cat("mirror".getBytes(StandardCharsets.UTF_8), java.util.Arrays.copyOfRange(b, 4, 12)));
        if (!MessageDigest.isEqual(t, java.util.Arrays.copyOfRange(b, 12, 44))) { mirrorBad = true; return 0; }
        return get64(b, 4);
    }
    private void mirrorSave(long gen) {
        byte[] b = new byte[44];
        b[0] = 'S'; b[1] = 'L'; b[2] = 'B'; b[3] = 'M';
        put64(b, 4, gen);
        System.arraycopy(hmac(kmac, cat("mirror".getBytes(StandardCharsets.UTF_8), java.util.Arrays.copyOfRange(b, 4, 12))), 0, b, 12, 32);
        try {
            if (prefs != null) {
                Object ed = prefs.getClass().getMethod("edit").invoke(prefs);
                ed.getClass().getMethod("putString", String.class, String.class).invoke(ed, "m", hex(b));
                ed.getClass().getMethod("commit").invoke(ed);
            } else if (mirrorFile != null) store(mirrorFile, b);
        } catch (Exception ignored) {
        }
    }
    private int ledgerCheck(Ledger L) {
        int r = ledgerLoad(L);
        long mg = mirrorLoad();
        if (r < 0 || mirrorBad) return LEDGER_TAMPERED;
        if (r == 0) return mg > 0 ? LEDGER_TAMPERED : OK;
        if (Long.compareUnsigned(L.gen, mg) < 0) return ROLLBACK;
        return OK;
    }

    // ── 工具 ────────────────────────────────────────────
    private byte[] slotId(String slot) {
        return java.util.Arrays.copyOf(hmac(kmac, cat("slot|".getBytes(StandardCharsets.UTF_8), slot.getBytes(StandardCharsets.UTF_8))), 8);
    }
    private void xor(byte[] nonce, byte[] buf, int off, int len) {
        byte[] blk = new byte[20];
        System.arraycopy(nonce, 0, blk, 0, 16);
        for (int i = 0; i < len; i += 32) {
            put32(blk, 16, i / 32);
            byte[] ks = hmac(kenc, blk);
            for (int k = 0; k < 32 && i + k < len; k++) buf[off + i + k] ^= ks[k];
        }
    }
    private static boolean slotOk(String s) {
        return s != null && !s.isEmpty() && s.length() <= 200 && s.charAt(0) != '.' && s.indexOf('/') < 0 && s.indexOf('\\') < 0 && s.indexOf(':') < 0;
    }
    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
    private static byte[] cat(byte[] a, byte[] b) {
        byte[] r = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
    private static byte[] load(File f) {
        if (!f.isFile() || f.length() > (64L << 20)) return null;
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            byte[] b = new byte[(int) r.length()];
            r.readFully(b);
            return b;
        } catch (IOException e) {
            return null;
        }
    }
    /** 原子写：临时文件 → 刷盘 → 改名 */
    private static boolean store(File f, byte[] b) {
        File tmp = new File(f.getPath() + ".tmp");
        try (FileOutputStream o = new FileOutputStream(tmp)) {
            o.write(b);
            o.getFD().sync();
        } catch (IOException e) {
            tmp.delete();
            return false;
        }
        return tmp.renameTo(f) || (f.delete() && tmp.renameTo(f));
    }
    private static void put64(byte[] b, int o, long v) { for (int i = 0; i < 8; i++) b[o + i] = (byte) (v >>> (8 * i)); }
    private static long get64(byte[] b, int o) { long v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | (b[o + i] & 0xff); return v; }
    private static void put32(byte[] b, int o, int v) { for (int i = 0; i < 4; i++) b[o + i] = (byte) (v >>> (8 * i)); }
    private static int get32(byte[] b, int o) { return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24; }
    private static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x)); return s.toString(); }
    private static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16); return b; }
}
