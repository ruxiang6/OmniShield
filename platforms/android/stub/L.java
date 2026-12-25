package __PKG__;

import android.content.pm.ApplicationInfo;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Collection;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.json.JSONObject;

/**
 * SLB-Shield 安卓壳加载器（模板，加固时生成随机包名后编译）。
 * 密钥 K = HKDF(sha256(种子), APK 签名证书 SHA-256, "slb-android/v1")：
 * 被二次打包 / 重签名后证书变了，解出来的就是错误密钥——业务 DEX 根本加载不了。
 */
public final class L {
    static final byte[] SEED = {__SEED__};
    static final String CFG_NAME = "__CFG__";
    static final String PAY_NAME = "__PAY__";
    static final String IDX_NAME = "__IDX__";

    static volatile boolean installed;
    /** 非空 = 校验未通过（Android 9+ 由组件工厂换成替身组件提示后退出） */
    static volatile String blocked;
    static JSONObject cfg;
    static String certHex = "";
    static String apkPath = "";
    static String channel = "";
    /** 本次启动解密出的 SO 目录（落地即删模式） */
    static volatile String soDirPath;
    static ApplicationInfo appInfo;
    static String[] soNames;
    static String soBlob;
    static byte[] soKey;
    static File soDirF;

    /** 按需解密一个 SO（先写本体，再递归解密它依赖的、也在本应用 SO 清单里的库）；返回路径，不是本应用的 SO 返回 null */
    static synchronized String soFetch(String file) {
        if (soNames == null) return null;
        int idx = -1;
        for (int i = 0; i < soNames.length; i++) if (soNames[i].equals(file)) idx = i;
        if (idx < 0) return null;
        File out = new File(soDirF, file);
        try {
            if (!out.exists()) {
                extractSo(idx, out);
                for (String dep : needed(out)) soFetch(dep);
            }
            return out.getAbsolutePath();
        } catch (Throwable e) {
            G.dbg("so fetch fail " + file + " " + e);
            return null;
        }
    }

    static void extractSo(int idx, File out) throws Exception {
        final long[] lenHolder = new long[1];
        ZipFile z = new ZipFile(apkPath);
        InputStream in = new java.io.BufferedInputStream(z.getInputStream(z.getEntry("assets/" + soBlob)), 65536);
        File tmp = new File(soDirF, "." + Long.toHexString(System.nanoTime()));
        FileOutputStream fo = new FileOutputStream(tmp);
        java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
        try {
            int n = u32(in);
            long start = 0;
            for (int i = 0; i < n; i++) {
                byte[] nb = new byte[u32(in)];
                readFully(in, nb, nb.length);
                long l = u32(in) & 0xffffffffL;
                if (i < idx) start += l;
                if (i == idx) lenHolder[0] = l;
            }
            int chunks = u32(in);
            byte[] outb = new byte[262144];
            byte[] blob = new byte[0];
            long pos = 0;
            long len = lenHolder[0];
            for (int c = 0; c < chunks && pos < start + len; c++) {
                int size = u32(in);
                if (blob.length < size) blob = new byte[size];
                readFully(in, blob, size);
                inf.setInput(gcm(soKey, size == blob.length ? blob : java.util.Arrays.copyOf(blob, size), soBlob + "|" + c));
                while (!inf.needsInput() && !inf.finished()) {
                    int got = inf.inflate(outb);
                    long a = Math.max(pos, start), b = Math.min(pos + got, start + lenHolder[0]);
                    if (b > a) fo.write(outb, (int) (a - pos), (int) (b - a));
                    pos += got;
                }
            }
            java.util.Arrays.fill(outb, (byte) 0);
        } finally {
            inf.end();
            fo.close();
            in.close();
            z.close();
        }
        if (tmp.length() != lenHolder[0] || !tmp.renameTo(out)) {
            tmp.delete();
            throw new SecurityException("so-write");
        }
        out.setReadable(true, true);
    }

    /** ELF 的 DT_NEEDED（依赖库名） */
    static java.util.List<String> needed(File f) throws Exception {
        java.util.List<String> r = new java.util.ArrayList<String>();
        RandomAccessFile raf = new RandomAccessFile(f, "r");
        try {
            byte[] h = new byte[64];
            raf.readFully(h);
            boolean is64 = h[4] == 2;
            ByteBuffer hb = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
            long phoff = is64 ? hb.getLong(32) : hb.getInt(28) & 0xffffffffL;
            int phsz = hb.getShort(is64 ? 54 : 42) & 0xffff, phn = hb.getShort(is64 ? 56 : 44) & 0xffff;
            long dynOff = 0, dynSz = 0;
            long[][] loads = new long[phn][];
            for (int i = 0; i < phn; i++) {
                byte[] p = new byte[phsz];
                raf.seek(phoff + (long) i * phsz);
                raf.readFully(p);
                ByteBuffer pb = ByteBuffer.wrap(p).order(ByteOrder.LITTLE_ENDIAN);
                int type = pb.getInt(0);
                long off = is64 ? pb.getLong(8) : pb.getInt(4) & 0xffffffffL;
                long va = is64 ? pb.getLong(16) : pb.getInt(8) & 0xffffffffL;
                long fsz = is64 ? pb.getLong(32) : pb.getInt(16) & 0xffffffffL;
                if (type == 1) loads[i] = new long[]{va, off, fsz};
                if (type == 2) { dynOff = off; dynSz = fsz; }
            }
            if (dynSz == 0) return r;
            byte[] d = new byte[(int) dynSz];
            raf.seek(dynOff);
            raf.readFully(d);
            ByteBuffer db = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN);
            int es = is64 ? 16 : 8;
            long strtab = 0;
            java.util.List<Long> need = new java.util.ArrayList<Long>();
            for (int i = 0; i + es <= d.length; i += es) {
                long tag = is64 ? db.getLong(i) : db.getInt(i);
                long val = is64 ? db.getLong(i + 8) : db.getInt(i + 4) & 0xffffffffL;
                if (tag == 0) break;
                if (tag == 1) need.add(val);
                if (tag == 5) strtab = val;
            }
            long strOff = -1;
            for (long[] l : loads) if (l != null && strtab >= l[0] && strtab < l[0] + l[2]) strOff = strtab - l[0] + l[1];
            if (strOff < 0) return r;
            for (long n : need) {
                raf.seek(strOff + n);
                StringBuilder sb = new StringBuilder();
                int c;
                while ((c = raf.read()) > 0) sb.append((char) c);
                r.add(sb.toString());
            }
        } finally {
            raf.close();
        }
        return r;
    }

    static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        return m.doFinal(data);
    }

    /** RFC 5869 HKDF-SHA256，输出 32 字节 */
    static byte[] hkdf(byte[] ikm, byte[] salt, String info) throws Exception {
        byte[] prk = hmac(salt, ikm);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(info.getBytes("UTF-8"));
        o.write(1);
        byte[] t = hmac(prk, o.toByteArray());
        byte[] r = new byte[32];
        System.arraycopy(t, 0, r, 0, 32);
        return r;
    }

    static byte[] gcm(byte[] key, byte[] blob, String aad) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        // 布局：iv(12) | tag(16) | 密文 —— Java 要求 tag 放在密文末尾，这里重排
        byte[] iv = new byte[12];
        System.arraycopy(blob, 0, iv, 0, 12);
        byte[] ct = new byte[blob.length - 12];
        System.arraycopy(blob, 28, ct, 0, blob.length - 28);
        System.arraycopy(blob, 12, ct, blob.length - 28, 16);
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad.getBytes("UTF-8"));
        return c.doFinal(ct);
    }

    static byte[] readEntry(ZipFile z, String name) throws Exception {
        ZipEntry e = z.getEntry(name);
        if (e == null) return null;
        InputStream in = z.getInputStream(e);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
        in.close();
        return o.toByteArray();
    }

    // ── 直接从 APK 文件读签名证书（v3 / v2 签名块，退回 v1），不经过可被 Hook 的 PackageManager ──
    static byte[] signingCert(String apk) throws Exception {
        RandomAccessFile f = new RandomAccessFile(apk, "r");
        try {
            long len = f.length();
            int max = (int) Math.min(len, 65535 + 22);
            byte[] tail = new byte[max];
            f.seek(len - max);
            f.readFully(tail);
            int eocd = -1;
            for (int i = max - 22; i >= 0; i--)
                if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) { eocd = i; break; }
            if (eocd >= 0) {
                ByteBuffer t = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN);
                long cdOff = t.getInt(eocd + 16) & 0xffffffffL;
                byte[] foot = new byte[24];
                f.seek(cdOff - 24);
                f.readFully(foot);
                if (new String(foot, 8, 16, "ISO-8859-1").equals("APK Sig Block 42")) {
                    long size = ByteBuffer.wrap(foot).order(ByteOrder.LITTLE_ENDIAN).getLong(0);
                    byte[] blk = new byte[(int) size - 24];
                    f.seek(cdOff - size); // 键值对从「第一个 size 字段」之后开始，到尾部 size+magic 之前结束
                    f.readFully(blk);
                    ByteBuffer b = ByteBuffer.wrap(blk).order(ByteOrder.LITTLE_ENDIAN);
                    byte[] v2 = null, v3 = null;
                    while (b.remaining() >= 12) {
                        long plen = b.getLong();
                        int id = b.getInt();
                        int vlen = (int) plen - 4;
                        byte[] v = new byte[vlen];
                        b.get(v);
                        if (id == 0x881155ff) channel = new String(v, "UTF-8"); // 渠道号（多渠道打包写入，随上报发给服务端）
                        if (id == 0xf05368c0) v3 = v;
                        else if (id == 0x7109871a) v2 = v;
                    }
                    byte[] v = v3 != null ? v3 : v2;
                    if (v != null) {
                        ByteBuffer s = ByteBuffer.wrap(v).order(ByteOrder.LITTLE_ENDIAN);
                        s.getInt(); // signers 序列长度
                        s.getInt(); // 第一个 signer 长度
                        int sdLen = s.getInt(); // signed data
                        ByteBuffer sd = (ByteBuffer) s.slice().order(ByteOrder.LITTLE_ENDIAN).limit(sdLen);
                        int digLen = sd.getInt();
                        sd.position(sd.position() + digLen);
                        sd.getInt(); // certificates 序列长度
                        int cLen = sd.getInt();
                        byte[] cert = new byte[cLen];
                        sd.get(cert);
                        return cert;
                    }
                }
            }
        } finally {
            f.close();
        }
        // v1：META-INF/*.RSA|DSA|EC 里的 PKCS#7
        ZipFile z = new ZipFile(apk);
        try {
            Enumeration<? extends ZipEntry> en = z.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.startsWith("META-INF/") && (n.endsWith(".RSA") || n.endsWith(".DSA") || n.endsWith(".EC"))) {
                    Collection<? extends Certificate> cs = CertificateFactory.getInstance("X.509").generateCertificates(z.getInputStream(z.getEntry(n)));
                    for (Certificate c : cs) return c.getEncoded();
                }
            }
        } finally {
            z.close();
        }
        throw new SecurityException("nocert");
    }

    static byte[] inflate(byte[] in) throws Exception {
        java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
        inf.setInput(in);
        ByteArrayOutputStream o = new ByteArrayOutputStream(in.length * 3);
        byte[] b = new byte[65536];
        while (!inf.finished()) {
            int n = inf.inflate(b);
            if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
            o.write(b, 0, n);
        }
        inf.end();
        return o.toByteArray();
    }

    /** 把抽取表里的指令全部写回各 DEX 缓冲区，并重算校验和（ART 打开内存 DEX 时会校验） */
    static void fxRestore(ByteBuffer[] dexes, byte[] t) {
        ByteBuffer tb = ByteBuffer.wrap(t).order(ByteOrder.LITTLE_ENDIAN);
        int nd = tb.getInt(0), off = 4, total = 0;
        int[][] hdr = new int[nd][];
        for (int i = 0; i < nd; i++) {
            int n = tb.getInt(off + 8);
            hdr[i] = new int[]{off + 12, n};
            off += 12 + n * 12;
            total += n;
        }
        int data = off;
        for (int i = 0; i < nd && i < dexes.length; i++) {
            ByteBuffer d = dexes[i];
            for (int k = 0; k < hdr[i][1]; k++) {
                int p = hdr[i][0] + k * 12, codeOff = tb.getInt(p + 4), len = tb.getInt(p + 8);
                for (int j = 0; j < len; j++) d.put(codeOff + 16 + j, t[data + j]);
                data += len;
            }
            java.util.zip.Adler32 a = new java.util.zip.Adler32();
            byte[] buf = new byte[65536];
            for (int pos = 12; pos < d.capacity(); pos += buf.length) {
                int n = Math.min(buf.length, d.capacity() - pos);
                for (int j = 0; j < n; j++) buf[j] = d.get(pos + j);
                a.update(buf, 0, n);
            }
            int c = (int) a.getValue();
            d.put(8, (byte) c).put(9, (byte) (c >> 8)).put(10, (byte) (c >> 16)).put(11, (byte) (c >> 24));
        }
    }

    /** 数据库密钥：随机 32 字节，用 Android Keystore 里的不可导出密钥包裹后存在 no_backup 目录 */
    static byte[] dbKey(ApplicationInfo ai) throws Exception {
        File dir = new File(ai.dataDir, "no_backup");
        dir.mkdirs();
        File f = new File(dir, ".slbdb_" + hex(sha256(ai.packageName.getBytes("UTF-8"))).substring(0, 10));
        String alias = "slb_db_" + hex(sha256(("db|" + ai.packageName).getBytes("UTF-8"))).substring(0, 10);
        java.security.KeyStore ks = java.security.KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        javax.crypto.SecretKey wk = ks.containsAlias(alias) ? (javax.crypto.SecretKey) ks.getKey(alias, null) : null;
        if (wk != null && f.exists()) {
            byte[] b = new byte[(int) f.length()];
            java.io.FileInputStream in = new java.io.FileInputStream(f);
            int n = 0, r;
            while (n < b.length && (r = in.read(b, n, b.length - n)) > 0) n += r;
            in.close();
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, wk, new GCMParameterSpec(128, b, 0, 12));
            return c.doFinal(b, 12, b.length - 12);
        }
        if (wk == null) {
            javax.crypto.KeyGenerator g = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore");
            g.init(new android.security.keystore.KeyGenParameterSpec.Builder(alias, android.security.keystore.KeyProperties.PURPOSE_ENCRYPT | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
            wk = g.generateKey();
        }
        byte[] k = new byte[32];
        new java.security.SecureRandom().nextBytes(k);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, wk);
        byte[] ct = c.doFinal(k);
        java.io.FileOutputStream o = new java.io.FileOutputStream(f);
        o.write(c.getIV(), 0, 12);
        o.write(ct);
        o.close();
        return k;
    }

    static Field field(Class<?> c, String name) throws Exception {
        for (Class<?> k = c; k != null; k = k.getSuperclass()) {
            try {
                Field f = k.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException ignored) {
            }
        }
        throw new NoSuchFieldException(name);
    }

    static JSONObject config(ZipFile z) throws Exception {
        byte[] blob = readEntry(z, "assets/" + CFG_NAME);
        byte[] k = hkdf(sha256(SEED), sha256(CFG_NAME.getBytes("UTF-8")), "slb-android/cfg");
        return new JSONObject(new String(gcm(k, blob, CFG_NAME), "UTF-8"));
    }

    static volatile ClassLoader loader;

    /**
     * SO 加壳：按本机 ABI 顺序挑第一份可用的密文，解密到私有目录（按构建号缓存，只在首次启动或升级后解密）。
     * 返回目录路径；没有加密 SO 时返回 null。
     */
    static String soDir(ZipFile z, byte[] key, ApplicationInfo ai) throws Exception {
        JSONObject so = cfg.optJSONObject("so");
        if (so == null || so.length() == 0) return null;
        String abi = null;
        for (String a : Build.SUPPORTED_ABIS) if (so.has(a)) { abi = a; break; }
        if (abi == null) return null;
        String name = so.getString(abi);
        boolean eph = cfg.optBoolean("soEph", true);
        File dir;
        File mark = null;
        String ver = cfg.optString("buildId") + "|" + certHex;
        if (eph) {
            // SO 防盗用（落地即删）：每次启动解密到新的随机目录，旧目录全部清掉；SO 被加载后由 G 立即删除磁盘文件
            File[] old = new File(ai.dataDir).listFiles();
            if (old != null) for (File f : old) if (f.getName().startsWith("app_s")) del(f);
            byte[] r = new byte[8];
            new java.security.SecureRandom().nextBytes(r);
            dir = new File(ai.dataDir, "app_s" + hex(r));
        } else {
            dir = new File(ai.dataDir, "app_s" + Integer.toHexString(name.hashCode()));
            mark = new File(dir, ".v");
            if (mark.exists() && ver.equals(new String(readAll(new java.io.FileInputStream(mark)), "UTF-8"))) return dir.getAbsolutePath();
            File[] old = new File(ai.dataDir).listFiles();
            if (old != null) for (File f : old) if (f.getName().startsWith("app_s")) del(f);
        }
        dir.mkdirs();
        if (eph) {
            // 落地即删：随机目录、逐个解密（写临时文件后改名）
            InputStream h = new java.io.BufferedInputStream(z.getInputStream(z.getEntry("assets/" + name)), 4096);
            try {
                int n = u32(h);
                soNames = new String[n];
                for (int i = 0; i < n; i++) {
                    byte[] nb = new byte[u32(h)];
                    readFully(h, nb, nb.length);
                    soNames[i] = new String(nb, "UTF-8");
                    u32(h);
                }
            } finally {
                h.close();
            }
            soBlob = name;
            soKey = key;
            soDirF = dir;
            soDirPath = dir.getAbsolutePath();
            for (String n : soNames) soFetch(n); // 全部解密到随机目录；被系统加载后由 G 立即删除磁盘文件
            return soDirPath;
        }
        InputStream in = new java.io.BufferedInputStream(z.getInputStream(z.getEntry("assets/" + name)), 65536);
        try {
            int n = u32(in);
            String[] names = new String[n];
            int[] lens = new int[n];
            for (int i = 0; i < n; i++) {
                byte[] nb = new byte[u32(in)];
                readFully(in, nb, nb.length);
                names[i] = new String(nb, "UTF-8");
                lens[i] = u32(in);
            }
            int chunks = u32(in);
            java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
            byte[] out = new byte[262144];
            byte[] blob = new byte[0];
            int cur = 0, left = lens.length > 0 ? lens[0] : 0;
            FileOutputStream fo = n > 0 ? new FileOutputStream(new File(dir, names[0])) : null;
            for (int c = 0; c < chunks; c++) {
                int size = u32(in);
                if (blob.length < size) blob = new byte[size];
                readFully(in, blob, size);
                inf.setInput(gcm(key, size == blob.length ? blob : java.util.Arrays.copyOf(blob, size), name + "|" + c));
                while (!inf.needsInput() && !inf.finished()) {
                    int got = inf.inflate(out), off = 0;
                    while (got > 0) {
                        while (left == 0) {
                            fo.close();
                            cur++;
                            if (cur >= n) throw new SecurityException("so-overflow");
                            fo = new FileOutputStream(new File(dir, names[cur]));
                            left = lens[cur];
                        }
                        int k = Math.min(got, left);
                        fo.write(out, off, k);
                        off += k;
                        got -= k;
                        left -= k;
                    }
                }
            }
            inf.end();
            if (fo != null) fo.close();
            if (cur != n - 1 || left != 0) throw new SecurityException("so-short");
        } finally {
            in.close();
        }
        for (String f : dir.list()) new File(dir, f).setReadable(true, true);
        FileOutputStream m = new FileOutputStream(mark);
        m.write(ver.getBytes("UTF-8"));
        m.close();
        return dir.getAbsolutePath();
    }

    static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[4096];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return o.toByteArray();
    }

    static void del(File f) {
        File[] c = f.listFiles();
        if (c != null) for (File x : c) del(x);
        f.delete();
    }

    static int u32(InputStream in) throws Exception {
        int a = in.read(), b = in.read(), c = in.read(), d = in.read();
        if ((a | b | c | d) < 0) throw new java.io.EOFException();
        return a | (b << 8) | (c << 16) | (d << 24);
    }

    static void readFully(InputStream in, byte[] buf, int len) throws Exception {
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new java.io.EOFException();
            off += n;
        }
    }

    /**
     * 业务 DEX 密文：[个数][各 DEX 长度…][分块数] 后接分块 [长度][iv|tag|密文]，每块 1MB 独立 GCM（AAD = 名称|序号）。
     * 逐块解密 → 解压，直接写进堆外内存：Java 堆峰值只有几 MB，小内存机型也不会因此失败。
     */
    static ByteBuffer[] payload(ZipFile z, byte[] key) throws Exception {
        InputStream in = new java.io.BufferedInputStream(z.getInputStream(z.getEntry("assets/" + PAY_NAME)), 65536);
        try {
            int count = u32(in);
            ByteBuffer[] dexes = new ByteBuffer[count];
            for (int i = 0; i < count; i++) dexes[i] = ByteBuffer.allocateDirect(u32(in));
            int chunks = u32(in);
            java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
            byte[] out = new byte[262144];
            byte[] blob = new byte[0];
            int cur = 0;
            for (int c = 0; c < chunks; c++) {
                int size = u32(in);
                if (blob.length < size) blob = new byte[size];
                readFully(in, blob, size);
                byte[] plain = gcm(key, size == blob.length ? blob : java.util.Arrays.copyOf(blob, size), PAY_NAME + "|" + c);
                inf.setInput(plain);
                while (!inf.needsInput() && !inf.finished()) {
                    int n = inf.inflate(out);
                    int off = 0;
                    while (n > 0) {
                        while (cur < count && !dexes[cur].hasRemaining()) cur++;
                        if (cur >= count) throw new SecurityException("overflow");
                        int k = Math.min(n, dexes[cur].remaining());
                        dexes[cur].put(out, off, k);
                        off += k;
                        n -= k;
                    }
                }
            }
            // 防内存 dump：zlib 的 32KB 滑动窗口里留着最后一段明文 —— 用同一个解压器再解一段全零数据冲刷窗口；输出缓冲区清零
            try {
                java.util.zip.Deflater df = new java.util.zip.Deflater(1, true);
                df.setInput(new byte[65536]);
                df.finish();
                byte[] zc = new byte[2048];
                int zl = df.deflate(zc);
                df.end();
                inf.reset();
                inf.setInput(zc, 0, zl);
                while (!inf.finished() && !inf.needsInput()) inf.inflate(out);
            } catch (Throwable ignored) {
            }
            java.util.Arrays.fill(out, (byte) 0);
            inf.end();
            for (ByteBuffer d : dexes) {
                if (d.hasRemaining()) throw new SecurityException("short");
                d.rewind();
            }
            return dexes;
        } finally {
            in.close();
        }
    }

    /**
     * 安装：解密业务 DEX，返回装载它的 ClassLoader（父加载器 = 系统给应用的加载器，原生库路径照旧）。
     * Android 10+ 纯内存加载；更低版本短暂落盘到私有目录，加载后立即删除。失败时返回原加载器并标记阻断。
     */
    static synchronized ClassLoader install(ClassLoader target, ApplicationInfo ai) {
        if (loader != null) return loader;
        apkPath = ai.sourceDir;
        try {
            ZipFile z = new ZipFile(apkPath);
            try {
                cfg = config(z);
                G.preflight(ai);
                if (blocked != null) return target; // 预检命中且策略为退出：不再解密业务代码
                byte[] cert = signingCert(apkPath);
                byte[] certHash = sha256(cert);
                certHex = hex(certHash);
                if (!certHex.equals(cfg.optString("cert"))) G.note("D06", "integrity", "cert");
                byte[] key;
                JSONObject nk = cfg.optJSONObject("nk");
                if (nk != null) {
                    // 原生核心派生密钥：库被打补丁 / 被调试 / 被注入时算出来的密钥就是错的
                    try {
                        System.loadLibrary(cfg.getString("nlib"));
                        N.ok = true;
                        String w = nk.optString(N.a(), "");
                        if (w.length() != 64) throw new SecurityException("abi");
                        byte[] wb = new byte[32];
                        for (int i = 0; i < 32; i++) wb[i] = (byte) Integer.parseInt(w.substring(i * 2, i * 2 + 2), 16);
                        key = N.k(sha256(SEED), certHash, wb, cfg.optInt("nmode"));
                        if (key == null) throw new SecurityException("nk");
                        if (cfg.optBoolean("db")) {
                            // SQLite 透明加密：数据库密钥由 Android Keystore 保护（跨版本升级不变），在业务代码运行前接管系统 SQLite
                            try {
                                String pre = ai.dataDir + "\n/data/data/" + ai.packageName + "/" + (Build.VERSION.SDK_INT >= 24 && ai.deviceProtectedDataDir != null ? "\n" + ai.deviceProtectedDataDir : "");
                                appInfo = ai;
                                byte[] dk = null;
                                try {
                                    dk = dbKey(ai);
                                } catch (Throwable e) {
                                    G.dbg("sqlite key deferred " + e); // Android 10 等：此时 Keystore 拿不到应用 Context，改为首次打开数据库时再取
                                }
                                int r = N.d(dk, pre, ai.dataDir + "/databases");
                                G.dbg("sqlite vfs " + r);
                            } catch (Throwable e) {
                                G.dbg("sqlite vfs fail " + e);
                            }
                        }
                    } catch (Throwable e) {
                        G.note("D06", "integrity", "native:" + e);
                        fail("D06");
                        return target;
                    }
                } else key = hkdf(sha256(SEED), certHash, "slb-android/v1");
                if (cfg.optBoolean("noShell")) {
                    // 纯原生模式：业务 DEX 由系统多 DEX 直接加载（没有载荷）；没有「解不开就跑不了」兜底，签名不符显式阻断
                    if (!certHex.equals(cfg.optString("cert"))) {
                        fail("D06");
                        return target;
                    }
                    rnKey = key;
                    loader = target;
                    String vmName = cfg.optString("vm", "");
                    if (vmName.length() > 0) {
                        byte[] vb = inflate(gcm(key, readEntry(z, "assets/" + vmName), vmName));
                        int n = N.ok ? N.y(vb) : -9;
                        java.util.Arrays.fill(vb, (byte) 0);
                        int r = n > 0 ? N.r(target.loadClass(cfg.optString("vmc"))) : -9;
                        G.dbg("vm " + n + " " + r);
                        if (n <= 0 || r != 0) {
                            G.note("D06", "integrity", "vm:" + n + "/" + r);
                            fail("D06");
                            return target;
                        }
                    }
                    G.dbg("noShell");
                    installed = true;
                    return target;
                }
                ByteBuffer[] dexes;
                try {
                    dexes = payload(z, key);
                } catch (Exception e) {
                    G.note("D06", "integrity", "payload:" + e);
                    fail("D06");
                    return target;
                }
                rnKey = key;
                int count = dexes.length;
                // 函数抽取：Android 10+ 交给原生层 hook ART 按需回填；否则在加载前把指令全部写回
                String fxName = cfg.optString("fx", "");
                if (fxName.length() > 0) {
                    byte[] tbl = inflate(gcm(key, readEntry(z, "assets/" + fxName), fxName));
                    int r = Build.VERSION.SDK_INT >= 29 && N.ok && cfg.optBoolean("fxHook", true) ? N.x(tbl) : 0;
                    G.dbg("fx " + r);
                    if (r != 1) fxRestore(dexes, tbl);
                    java.util.Arrays.fill(tbl, (byte) 0);
                }
                String libs = libPath(ai, z);
                String so = soDir(z, key, ai);
                if (so != null) libs = so + File.pathSeparator + libs;
                if (Build.VERSION.SDK_INT >= 29) {
                    loader = new dalvik.system.InMemoryDexClassLoader(dexes, libs, target);
                } else if ((Build.VERSION.SDK_INT >= 27 || (Build.VERSION.SDK_INT == 26 && count == 1)) && (loader = memLoader(dexes, libs, target)) != null) {
                    // Android 8.x：内存加载（不落盘、无 oat / vdex 只读映射，内存 DEX 头可抹除）；原生库目录从同参数的 PathClassLoader 复制过来
                } else {
                    File dir = new File(ai.dataDir, "code_cache/.s" + Integer.toHexString(PAY_NAME.hashCode()));
                    dir.mkdirs();
                    StringBuilder path = new StringBuilder();
                    File[] files = new File[count];
                    for (int i = 0; i < count; i++) {
                        files[i] = new File(dir, Long.toHexString(System.nanoTime()) + i + ".dex");
                        FileOutputStream o = new FileOutputStream(files[i]);
                        dexes[i].rewind();
                        o.getChannel().write(dexes[i]);
                        o.close();
                        files[i].setReadOnly();
                        if (i > 0) path.append(File.pathSeparator);
                        path.append(files[i].getAbsolutePath());
                    }
                    // 优化目录必须与 dex 所在目录不同：Android 7 及以下 oat 路径 = 优化目录 + dex 文件名，同目录会覆盖 dex 本身导致加载失败
                    File opt = new File(dir, "o");
                    opt.mkdirs();
                    loader = new dalvik.system.DexClassLoader(path.toString(), opt.getAbsolutePath(), libs, target);
                    for (File f : files) f.delete();
                    // oat / vdex 里含完整 dex：已映射进内存，磁盘上的立即删除（Android 7 在 o/，8.0 ~ 9 在 oat/）
                    del(opt);
                    del(new File(dir, "oat"));
                }
                // 代码虚拟化：交出虚拟化字节码，并给业务加载器里的解释器入口类注册原生方法（业务代码运行前必须完成）
                String vmName = cfg.optString("vm", "");
                if (vmName.length() > 0) {
                    byte[] vb = inflate(gcm(key, readEntry(z, "assets/" + vmName), vmName));
                    int n = N.ok ? N.y(vb) : -9;
                    java.util.Arrays.fill(vb, (byte) 0);
                    int r = n > 0 ? N.r(loader.loadClass(cfg.optString("vmc"))) : -9;
                    G.dbg("vm " + n + " " + r);
                    if (n <= 0 || r != 0) {
                        G.note("D06", "integrity", "vm:" + n + "/" + r);
                        fail("D06");
                        return target;
                    }
                }
                // 防内存 dump：ART 已把业务 DEX 拷进自己的内存。① 原生层抹掉 ART 副本的头部特征 ② 清零我们手里的明文缓冲区
                if (cfg.optBoolean("wipe", true)) {
                    try {
                        int[] sums = new int[count];
                        for (int i = 0; i < count; i++) sums[i] = (dexes[i].get(8) & 0xff) | (dexes[i].get(9) & 0xff) << 8 | (dexes[i].get(10) & 0xff) << 16 | (dexes[i].get(11) & 0xff) << 24;
                        // Android 6 及以下反射（注解 / 泛型签名）经 com.android.dex.Dex 重新解析内存 DEX 并校验魔数：不能抹头
                        if (N.ok && Build.VERSION.SDK_INT >= 24) G.dbg("dex wipe " + N.w(sums));
                        byte[] zero = new byte[65536];
                        for (ByteBuffer d : dexes) {
                            d.clear();
                            while (d.hasRemaining()) d.put(zero, 0, Math.min(zero.length, d.remaining()));
                        }
                    } catch (Throwable e) {
                        G.dbg("dex wipe fail " + e);
                    }
                }
                installed = true;
                return loader;
            } finally {
                z.close();
            }
        } catch (Throwable t) {
            G.note("D06", "integrity", "install:" + t);
            if (cfg != null && cfg.optBoolean("debug")) android.util.Log.w("SLBShield", "install", t);
            fail("D06");
            return target;
        }
    }

    /**
     * React Native 包加密（JS / Hermes 字节码）：业务 DEX 里 RN 读包（loadScriptFromAssets）之前调这里。
     * 第一次解密 assets 里的密文交给原生核心；之后每次都让原生核心重新接管已加载的应用库（覆盖后加载的库），明文只在内存里
     */
    static byte[] rnKey;

    /** Unity IL2CPP 元数据密钥交给原生核心并接管已加载的应用库（可重复调用，已接管的不重复改） */
    static boolean uaDone;
    /**
     * Unity 资源加密表：解析自身 APK 的中央目录，找出加密条目（cfg.ua：条目名 → 随机数）的数据起点（zipalign / 签名后偏移才确定，所以运行时算），
     * 组装成 'A' | 条目数 | 资源密钥 | 热更新校验密钥 | 条目 × (起点, 长度, 子密钥 = SHA256(资源密钥 ‖ 随机数)) | APK 路径，交给原生核心
     */
    static byte[] uaTable(byte[] dk) throws Exception {
        JSONObject ua = cfg.optJSONObject("ua");
        String uh = cfg.optString("uh", "");
        if (ua == null && uh.length() == 0) return null;
        if (ua == null) ua = new JSONObject();
        byte[] salt = "u".getBytes("UTF-8");
        byte[] ek = hkdf(dk, salt, "slb-unity-asset-e");
        // 热更新密钥（每个应用固定、跨版本通用；没配时全 0）
        byte[] mk = new byte[32];
        if (uh.length() == 64) for (int i = 0; i < 32; i++) mk[i] = (byte) Integer.parseInt(uh.substring(i * 2, i * 2 + 2), 16);
        java.util.ArrayList<long[]> ents = new java.util.ArrayList<long[]>();
        java.util.ArrayList<byte[]> ks = new java.util.ArrayList<byte[]>();
        RandomAccessFile f = new RandomAccessFile(apkPath, "r");
        try {
            long len = f.length();
            int tail = (int) Math.min(len, 65557);
            byte[] t = new byte[tail];
            f.seek(len - tail);
            f.readFully(t);
            ByteBuffer tb = ByteBuffer.wrap(t).order(ByteOrder.LITTLE_ENDIAN);
            int e = -1;
            for (int i = tail - 22; i >= 0; i--) if (tb.getInt(i) == 0x06054b50) { e = i; break; }
            if (e < 0) return null;
            int cdN = tb.getShort(e + 10) & 0xffff;
            long cdSize = tb.getInt(e + 12) & 0xffffffffL;
            long cdOff = tb.getInt(e + 16) & 0xffffffffL;
            byte[] cd = new byte[(int) cdSize];
            f.seek(cdOff);
            f.readFully(cd);
            ByteBuffer c = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN);
            byte[] lh = new byte[30];
            for (int p = 0, k = 0; k < cdN && p + 46 <= cd.length; k++) {
                int nl = c.getShort(p + 28) & 0xffff, xl = c.getShort(p + 30) & 0xffff, cl = c.getShort(p + 32) & 0xffff;
                int method = c.getShort(p + 10) & 0xffff;
                long csize = c.getInt(p + 20) & 0xffffffffL;
                long lho = c.getInt(p + 42) & 0xffffffffL;
                String name = new String(cd, p + 46, nl, "UTF-8");
                String nonce = ua.optString(name, "");
                if (nonce.length() == 32 && method == 0) {
                    f.seek(lho);
                    f.readFully(lh);
                    ByteBuffer l = ByteBuffer.wrap(lh).order(ByteOrder.LITTLE_ENDIAN);
                    long start = lho + 30 + (l.getShort(26) & 0xffff) + (l.getShort(28) & 0xffff);
                    byte[] seed = new byte[48];
                    System.arraycopy(ek, 0, seed, 0, 32);
                    for (int i = 0; i < 16; i++) seed[32 + i] = (byte) Integer.parseInt(nonce.substring(i * 2, i * 2 + 2), 16);
                    ents.add(new long[] {start, csize, ks.size()});
                    ks.add(sha256(seed));
                }
                p += 46 + nl + xl + cl;
            }
        } finally {
            f.close();
        }
        java.util.Collections.sort(ents, new java.util.Comparator<long[]>() {
            public int compare(long[] a, long[] b) {
                return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0;
            }
        });
        byte[] path = apkPath.getBytes("UTF-8");
        ByteBuffer o = ByteBuffer.allocate(69 + ents.size() * 48 + path.length).order(ByteOrder.LITTLE_ENDIAN);
        o.put((byte) 'A').putInt(ents.size()).put(ek).put(mk);
        for (long[] x : ents) o.putLong(x[0]).putLong(x[1]).put(ks.get((int) x[2]));
        o.put(path);
        java.util.Arrays.fill(ek, (byte) 0);
        java.util.Arrays.fill(mk, (byte) 0);
        return o.array();
    }

    static boolean obDone;
    /** 外部 OBB 表：'SLBOB1\0\0' | 条目数 | 条目 × (名字长 u16, 文件名, 子密钥 = SHA256(资源密钥 ‖ 随机数))，密钥与资源加密同源 */
    static byte[] obTable(byte[] dk) throws Exception {
        JSONObject ob = cfg.optJSONObject("ob");
        if (ob == null || ob.length() == 0) return null;
        byte[] ek = hkdf(dk, "u".getBytes("UTF-8"), "slb-unity-asset-e");
        java.util.ArrayList<byte[]> names = new java.util.ArrayList<byte[]>();
        java.util.Iterator<String> it = ob.keys();
        while (it.hasNext()) names.add(it.next().getBytes("UTF-8"));
        int size = 12;
        for (byte[] n : names) size += 2 + n.length + 32;
        ByteBuffer o = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        o.put("SLBOB1".getBytes("UTF-8")).put((byte) 0).put((byte) 0).putInt(names.size());
        for (byte[] n : names) {
            String nonce = ob.getString(new String(n, "UTF-8"));
            byte[] seed = new byte[48];
            System.arraycopy(ek, 0, seed, 0, 32);
            for (int i = 0; i < 16; i++) seed[32 + i] = (byte) Integer.parseInt(nonce.substring(i * 2, i * 2 + 2), 16);
            o.putShort((short) n.length).put(n).put(sha256(seed));
        }
        java.util.Arrays.fill(ek, (byte) 0);
        return o.array();
    }

    static boolean aeDone;
    /** 脚本 / 资源加密表：'SLBAE1\0\0' | 条目数 | 条目 × (名字长 u16, 名字（assets 内相对路径）, 子密钥 = SHA256(ek ‖ 随机数)），名字按无符号字节序排好（原生二分查找） */
    static byte[] aeTable(byte[] dk) throws Exception {
        JSONObject ae = cfg.optJSONObject("ae");
        if (ae == null || ae.length() == 0) return null;
        byte[] ek = hkdf(dk, "a".getBytes("UTF-8"), "slb-asset-e");
        java.util.ArrayList<byte[]> names = new java.util.ArrayList<byte[]>();
        java.util.Iterator<String> it = ae.keys();
        while (it.hasNext()) names.add(it.next().getBytes("UTF-8"));
        java.util.Collections.sort(names, new java.util.Comparator<byte[]>() {
            public int compare(byte[] a, byte[] b) {
                for (int i = 0; i < Math.min(a.length, b.length); i++) if (a[i] != b[i]) return (a[i] & 0xff) - (b[i] & 0xff);
                return a.length - b.length;
            }
        });
        int size = 12;
        for (byte[] n : names) size += 2 + n.length + 32;
        ByteBuffer o = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        o.put("SLBAE1".getBytes("UTF-8")).put((byte) 0).put((byte) 0).putInt(names.size());
        for (byte[] n : names) {
            String nonce = ae.getString(new String(n, "UTF-8"));
            byte[] seed = new byte[48];
            System.arraycopy(ek, 0, seed, 0, 32);
            for (int i = 0; i < 16; i++) seed[32 + i] = (byte) Integer.parseInt(nonce.substring(i * 2, i * 2 + 2), 16);
            o.putShort((short) n.length).put(n).put(sha256(seed));
        }
        java.util.Arrays.fill(ek, (byte) 0);
        return o.array();
    }

    static synchronized void unity() {
        try {
            if (cfg == null || !N.ok || rnKey == null) return;
            boolean meta = cfg.optBoolean("unity");
            boolean ua = cfg.optJSONObject("ua") != null || cfg.optString("uh", "").length() > 0;
            boolean ae = cfg.optJSONObject("ae") != null;
            boolean ob = cfg.optJSONObject("ob") != null;
            if (!meta && !ua && !ae && !ob) return;
            if (ob && !obDone) {
                byte[] t = obTable(rnKey);
                obDone = true;
                if (t != null) {
                    G.dbg("obb " + N.u(t) + " files " + cfg.optJSONObject("ob").length());
                    java.util.Arrays.fill(t, (byte) 0);
                }
            }
            if (ae && !aeDone) {
                // 脚本 / 资源加密：表只交一次；之后每次加载原生库都重新接管新库的 AAsset 导入（N.u(null)）
                byte[] t = aeTable(rnKey);
                aeDone = true;
                if (t != null) {
                    G.dbg("assets-enc " + N.u(t) + " files " + cfg.optJSONObject("ae").length());
                    java.util.Arrays.fill(t, (byte) 0);
                }
            }
            if (!uaDone && ua) {
                byte[] t = uaTable(rnKey);
                if (t != null) {
                    int r2 = N.u(t);
                    G.dbg("unity assets " + r2 + " entries " + ((t.length - 69) / 48));
                    java.util.Arrays.fill(t, (byte) 0);
                }
                uaDone = true;
            }
            if (!meta) {
                N.u(null);
                return;
            }
            byte[] salt = "u".getBytes("UTF-8");
            byte[] k = new byte[64];
            System.arraycopy(hkdf(rnKey, salt, "slb-unity-meta-e"), 0, k, 0, 32);
            System.arraycopy(hkdf(rnKey, salt, "slb-unity-meta-m"), 0, k, 32, 32);
            if (cfg.optBoolean("debug")) N.u(new byte[2]); // 诊断（测试构建）：记录 hook 看到的路径
            int r = N.u(k);
            java.util.Arrays.fill(k, (byte) 0);
            G.dbg("unity " + r);
            if (cfg.optBoolean("debug")) {
                // 诊断（测试构建）：3 秒后再看一次接管到的导入项数与元数据打开次数
                new Thread(new Runnable() {
                    public void run() {
                        try {
                            Thread.sleep(3000);
                            G.dbg("unity later " + N.u(null) + " opens " + N.u(new byte[1]) + " asset-reads " + N.u(new byte[3]) + " ua " + N.u(new byte[4]) + " apk " + apkPath);
                            // 自检：外部存储里的 slba-test.bin（热更新密文）经接管后的 open 打开，应读到解密后的明文开头
                            try {
                                File tf = new File(G.app.getExternalFilesDir(null), "slba-test.bin");
                                if (tf.exists()) G.dbg("unity slba-test " + Integer.toHexString(N.u(("T" + tf.getAbsolutePath()).getBytes("UTF-8"))));
                            } catch (Throwable ignored) {
                            }
                            byte[] dg = new byte[2048];
                            int dn = N.u(dg);
                            G.dbg("unity paths\n" + new String(dg, 0, Math.max(0, dn), "UTF-8"));
                        } catch (Throwable ignored) {
                        }
                    }
                }).start();
            }
        } catch (Throwable e) {
            G.dbg("unity fail " + e);
        }
    }
    static final java.util.HashSet<String> rnDone = new java.util.HashSet<String>();
    static synchronized void rn(String url) {
        try {
            JSONObject m = cfg == null ? null : cfg.optJSONObject("rn");
            if (m == null || url == null || !N.ok || rnKey == null) return;
            String name = url.startsWith("assets://") ? url.substring(9) : url;
            String blob = m.optString(name, "");
            if (blob.length() == 0) return;
            byte[] plain = null;
            if (!rnDone.contains(name)) {
                ZipFile z = new ZipFile(apkPath);
                try {
                    plain = inflate(gcm(rnKey, readEntry(z, "assets/" + blob), blob));
                } finally {
                    z.close();
                }
            }
            int r = N.g(plain, name);
            if (plain != null) {
                if (r >= 0) rnDone.add(name);
                java.util.Arrays.fill(plain, (byte) 0);
            }
            G.dbg("rn " + name + " " + r);
            if (r <= 0 && !rnDone.contains(name)) G.note("D06", "integrity", "rn:" + r);
        } catch (Throwable e) {
            G.dbg("rn fail " + e);
        }
    }

    /**
     * 业务加载器的原生库搜索路径，与系统给应用的一致：解压目录 + 不解压安装（extractNativeLibs=false，新版构建默认）时 APK 内的 lib/ABI
     * （主包与各拆分包，形如 base.apk!/lib/arm64-v8a）。只给解压目录会导致 System.loadLibrary / dlopen 找不到留在 APK 里的库
     */
    static String libPath(ApplicationInfo ai, ZipFile z) {
        String libs = ai.nativeLibraryDir;
        try {
            if (Build.VERSION.SDK_INT < 23 || (ai.flags & ApplicationInfo.FLAG_EXTRACT_NATIVE_LIBS) != 0 || libs == null) return libs;
            String isa = libs.substring(libs.lastIndexOf('/') + 1);
            String[] cand = "arm64".equals(isa) ? new String[] {"arm64-v8a"} : "arm".equals(isa) ? new String[] {"armeabi-v7a", "armeabi"} : new String[] {isa};
            StringBuilder b = new StringBuilder(libs);
            java.util.ArrayList<String> apks = new java.util.ArrayList<String>();
            apks.add(ai.sourceDir);
            if (ai.splitSourceDirs != null) for (String x : ai.splitSourceDirs) apks.add(x);
            for (String apk : apks) {
                ZipFile zz = apk.equals(ai.sourceDir) ? z : new ZipFile(apk);
                try {
                    for (String c : cand) {
                        java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zz.entries();
                        boolean has = false;
                        String pre = "lib/" + c + "/";
                        while (en.hasMoreElements() && !has) has = en.nextElement().getName().startsWith(pre);
                        if (has) {
                            b.append(File.pathSeparator).append(apk).append("!/lib/").append(c);
                            break;
                        }
                    }
                } finally {
                    if (zz != z) zz.close();
                }
            }
            return b.toString();
        } catch (Throwable e) {
            G.dbg("libpath " + e);
            return libs;
        }
    }

    /** 解不出业务代码：Android 9+ 交给组件工厂显示提示界面；8.1 及以下由壳 Application 换上映射加载器后同样显示提示界面 */
    static void fail(String code) {
        if (cfg != null && (Build.VERSION.SDK_INT >= 28 || base != null)) blocked = code;
        else G.die(code);
    }

    /**
     * Android 8.x 内存加载：8.1 有 InMemoryDexClassLoader(ByteBuffer[], parent)，8.0 只能单个 DEX；
     * 这两个构造都不带原生库路径，把同参数 PathClassLoader 的原生库目录字段复制过来。失败返回 null，退回落盘加载
     */
    static ClassLoader memLoader(ByteBuffer[] dexes, String libs, ClassLoader parent) {
        try {
            ClassLoader l = Build.VERSION.SDK_INT >= 27 ? new dalvik.system.InMemoryDexClassLoader(dexes, parent) : new dalvik.system.InMemoryDexClassLoader(dexes[0], parent);
            ClassLoader ref = new dalvik.system.PathClassLoader("", libs, parent);
            Field pl = field(dalvik.system.BaseDexClassLoader.class, "pathList");
            Object a = pl.get(l), b = pl.get(ref);
            int n = 0;
            for (String name : new String[] {"nativeLibraryDirectories", "nativeLibraryPathElements"}) {
                try {
                    Field f = field(a.getClass(), name);
                    f.set(a, f.get(b));
                    n++;
                } catch (Throwable ignored) {
                }
            }
            return n == 2 ? l : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Android 8.1 及以下：壳 Application 的 base Context（没有组件工厂，阻断时靠它换类加载器） */
    static volatile android.content.Context base;

    /**
     * Android 8.1 及以下的阻断：系统用 LoadedApk.mClassLoader 按清单里的类名创建组件，
     * 换成映射加载器——界面 → 安全提示界面 B，服务 / 广播 / ContentProvider → 什么都不做的替身（与 Android 9+ 组件工厂的做法一致）
     */
    static boolean blockLoader(android.content.Context ctx) {
        try {
            android.content.pm.PackageManager pm = ctx.getPackageManager();
            android.content.pm.PackageInfo pi = pm.getPackageInfo(ctx.getPackageName(), android.content.pm.PackageManager.GET_ACTIVITIES | android.content.pm.PackageManager.GET_SERVICES
                    | android.content.pm.PackageManager.GET_RECEIVERS | android.content.pm.PackageManager.GET_PROVIDERS | android.content.pm.PackageManager.GET_DISABLED_COMPONENTS);
            java.util.HashMap<String, Class<?>> m = new java.util.HashMap<String, Class<?>>();
            if (pi.activities != null) for (android.content.pm.ActivityInfo x : pi.activities) m.put(x.name, B.class);
            if (pi.receivers != null) for (android.content.pm.ActivityInfo x : pi.receivers) m.put(x.name, B.Nop.class);
            if (pi.services != null) for (android.content.pm.ServiceInfo x : pi.services) m.put(x.name, B.Svc.class);
            if (pi.providers != null) for (android.content.pm.ProviderInfo x : pi.providers) m.put(x.name, B.Prov.class);
            Object loadedApk = field(ctx.getClass(), "mPackageInfo").get(ctx);
            java.lang.reflect.Field f = field(loadedApk.getClass(), "mClassLoader");
            f.set(loadedApk, new K((ClassLoader) f.get(loadedApk), m));
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    static final class K extends ClassLoader {
        private final java.util.Map<String, Class<?>> m;

        K(ClassLoader parent, java.util.Map<String, Class<?>> m) {
            super(parent);
            this.m = m;
        }

        @Override
        protected Class<?> loadClass(String n, boolean r) throws ClassNotFoundException {
            Class<?> c = m.get(n);
            return c != null ? c : super.loadClass(n, r);
        }
    }

    static String origApp() {
        return cfg == null ? "" : cfg.optString("app");
    }

    static String origFactory() {
        return cfg == null ? "" : cfg.optString("factory");
    }
}
