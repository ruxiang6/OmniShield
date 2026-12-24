package __PKG__;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * SLB-Shield 本地数据透明加密（SharedPreferences，免集成 SDK）。
 * 加固时把业务代码里的 Context.getSharedPreferences(name, mode) 改成 E.sp(context, name, mode)，返回加密包装：
 *   键名：HMAC 后存储（磁盘上看不到原键名）；值：AES-GCM，附加数据绑定键名与类型；
 *   数据密钥：随机生成，由 Android Keystore 密钥包裹（API 23+），低版本退回设备绑定派生；
 *   兼容：旧版本留下的明文条目照常读出，下次写入时自动转成密文（升级无感）。
 * 默认配置文件（包名_preferences）：默认不加密（系统 / androidx 设置界面直接读写它）；
 *   开启 dataEncrypt.defaultPrefs 时（F2），加固给本应用的 Context 子类（Activity / Application / Service…）注入
 *   getSharedPreferences 覆盖 → wrap()，设置界面经 Context 打开它时同样拿到加密包装；为兼容没有经过包装的读写路径，
 *   它的旧明文条目不做一次性迁移（照常读出，经包装写入时转成密文）。
 * Unity PlayerPrefs（包名.v2.playerprefs，UPP）：libunity 经 JNI 在 getApplicationContext() 上直接打开它（没有可改写的调用点），
 *   Unity 应用加固时同样注入覆盖，wrap() 对它返回加密包装，并把旧明文条目一次性转成密文（老版本存档升级后照常读出）。
 */
public final class E implements SharedPreferences {
    static final byte[] K0 = {__K__};
    static final String PFX = "_e";
    static final boolean DEF = __DEF__;
    static final boolean UPP = __UPP__;
    static final ConcurrentHashMap<String, E> CACHE = new ConcurrentHashMap<String, E>();
    static final Set<String> SKIP = new HashSet<String>();
    static volatile byte[] dk;
    static final SecureRandom RNG = new SecureRandom();

    static {
        String[] s = {__SKIP__};
        for (String x : s) SKIP.add(x);
    }

    final SharedPreferences raw;
    final String file;
    final ConcurrentHashMap<String, String> names = new ConcurrentHashMap<String, String>();
    final WeakHashMap<OnSharedPreferenceChangeListener, OnSharedPreferenceChangeListener> ls = new WeakHashMap<OnSharedPreferenceChangeListener, OnSharedPreferenceChangeListener>();

    public static SharedPreferences sp(Context c, String name, int mode) {
        SharedPreferences r = c.getSharedPreferences(name, mode);
        if (r instanceof E) return r; // Context 子类里的覆盖已经包装过
        boolean def = name != null && name.equals(c.getPackageName() + "_preferences");
        if (r == null || name == null || SKIP.contains(name) || (def && !DEF)) return r;
        return of(c, name, r, !def);
    }

    /** 注入到本应用 Context 子类的 getSharedPreferences 覆盖调用：只处理默认配置文件（DEF）与 Unity PlayerPrefs（UPP）；其他文件只在业务代码调用处加密，保持原范围 */
    public static SharedPreferences wrap(Context c, String name, SharedPreferences r) {
        if (r == null || r instanceof E || name == null || SKIP.contains(name)) return r;
        String pkg = c.getPackageName();
        if (UPP && name.equals(pkg + ".v2.playerprefs")) return of(c, name, r, true);
        if (!DEF || !name.equals(pkg + "_preferences")) return r;
        return of(c, name, r, false);
    }

    static SharedPreferences of(Context c, String name, SharedPreferences r, boolean migrate) {
        try {
            key(c);
        } catch (Throwable t) {
            return r; // 取不到密钥时退回明文，不影响业务
        }
        E e = CACHE.get(name);
        if (e == null || e.raw != r) {
            e = new E(r, name, migrate);
            CACHE.put(name, e);
        }
        return e;
    }

    E(SharedPreferences raw, String file, boolean migrate) {
        this.raw = raw;
        this.file = file;
        if (migrate) migrate();
    }

    /** 旧版本明文条目一次性转成密文（升级无感，转换后磁盘上不再有明文） */
    @SuppressWarnings("unchecked")
    void migrate() {
        try {
            Editor ed = null;
            for (Map.Entry<String, ?> e : raw.getAll().entrySet()) {
                String n = e.getKey();
                Object v = e.getValue();
                if (n == null || v == null || isEnc(n)) continue;
                char type = v instanceof String ? 's' : v instanceof Integer ? 'i' : v instanceof Long ? 'l' : v instanceof Float ? 'f' : v instanceof Boolean ? 'b' : v instanceof Set ? 'S' : 0;
                if (type == 0) continue;
                if (ed == null) ed = raw.edit();
                String k = ek(n);
                ed.putString(k, enc(k, n, type, type == 'S' ? new HashSet<String>((Set<String>) v) : v));
                ed.remove(n);
            }
            if (ed != null) ed.commit();
        } catch (Throwable ignored) {
        }
    }

    static boolean isEnc(String k) {
        return k.startsWith(PFX) && k.length() == PFX.length() + 27;
    }

    // ── 密钥 ──────────────────────────────────────────

    static synchronized void key(Context c) throws Exception {
        if (dk != null) return;
        Context a = c.getApplicationContext() != null ? c.getApplicationContext() : c;
        File dir = Build.VERSION.SDK_INT >= 21 ? a.getNoBackupFilesDir() : a.getFilesDir();
        File f = new File(dir, ".slbk_" + hex(hmac(K0, a.getPackageName().getBytes("UTF-8"))).substring(0, 12));
        if (Build.VERSION.SDK_INT >= 23) {
            String alias = "slb_sp_" + hex(hmac(K0, "alias".getBytes("UTF-8"))).substring(0, 10);
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            SecretKey wk = ks.containsAlias(alias) ? (SecretKey) ks.getKey(alias, null) : null;
            if (wk != null && f.exists()) {
                try {
                    byte[] b = read(f);
                    Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
                    ci.init(Cipher.DECRYPT_MODE, wk, new GCMParameterSpec(128, b, 0, 12));
                    dk = ci.doFinal(b, 12, b.length - 12);
                    return;
                } catch (Throwable ignored) {
                }
            }
            if (wk == null) {
                KeyGenerator g = KeyGenerator.getInstance("AES", "AndroidKeyStore");
                g.init(new android.security.keystore.KeyGenParameterSpec.Builder(alias, android.security.keystore.KeyProperties.PURPOSE_ENCRYPT | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256).build());
                wk = g.generateKey();
            }
            byte[] n = new byte[32];
            RNG.nextBytes(n);
            Cipher ci = Cipher.getInstance("AES/GCM/NoPadding");
            ci.init(Cipher.ENCRYPT_MODE, wk);
            byte[] ct = ci.doFinal(n);
            byte[] iv = ci.getIV();
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            o.write(iv, 0, 12);
            o.write(ct);
            write(f, o.toByteArray());
            dk = n;
        } else {
            String id = android.provider.Settings.Secure.getString(a.getContentResolver(), "android_id");
            dk = hmac(K0, ("dev|" + id + "|" + a.getPackageName()).getBytes("UTF-8"));
        }
    }

    static byte[] read(File f) throws Exception {
        FileInputStream in = new FileInputStream(f);
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[256];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return o.toByteArray();
    }

    static void write(File f, byte[] b) throws Exception {
        FileOutputStream o = new FileOutputStream(f);
        o.write(b);
        o.close();
    }

    static byte[] hmac(byte[] k, byte[] d) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(k, "HmacSHA256"));
        return m.doFinal(d);
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    // ── 编解码 ────────────────────────────────────────

    String ek(String name) {
        try {
            String k = PFX + Base64.encodeToString(hmac(dk, (file + "|" + name).getBytes("UTF-8")), Base64.NO_WRAP | Base64.NO_PADDING | Base64.URL_SAFE).substring(0, 27);
            names.put(k, name);
            return k;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    String enc(String k, String name, char type, Object v) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bo);
            o.writeUTF(name);
            switch (type) {
                case 's': o.writeUTF((String) v); break;
                case 'i': o.writeInt((Integer) v); break;
                case 'l': o.writeLong((Long) v); break;
                case 'f': o.writeFloat((Float) v); break;
                case 'b': o.writeBoolean((Boolean) v); break;
                case 'S': {
                    @SuppressWarnings("unchecked") Set<String> s = (Set<String>) v;
                    o.writeInt(s.size());
                    for (String x : s) o.writeUTF(x);
                    break;
                }
            }
            o.flush();
            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dk, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD((k + type).getBytes("UTF-8"));
            byte[] ct = c.doFinal(bo.toByteArray());
            byte[] all = new byte[13 + ct.length];
            all[0] = (byte) type;
            System.arraycopy(iv, 0, all, 1, 12);
            System.arraycopy(ct, 0, all, 13, ct.length);
            return Base64.encodeToString(all, Base64.NO_WRAP);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** 返回 {名称, 类型, 值}；解不开返回 null */
    Object[] dec(String k, Object stored) {
        if (!(stored instanceof String)) return null;
        try {
            byte[] all = Base64.decode((String) stored, Base64.NO_WRAP);
            char type = (char) all[0];
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dk, "AES"), new GCMParameterSpec(128, all, 1, 12));
            c.updateAAD((k + type).getBytes("UTF-8"));
            byte[] pt = c.doFinal(all, 13, all.length - 13);
            DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(pt));
            String name = in.readUTF();
            Object v;
            switch (type) {
                case 's': v = in.readUTF(); break;
                case 'i': v = in.readInt(); break;
                case 'l': v = in.readLong(); break;
                case 'f': v = in.readFloat(); break;
                case 'b': v = in.readBoolean(); break;
                case 'S': {
                    int n = in.readInt();
                    Set<String> s = new HashSet<String>();
                    for (int i = 0; i < n; i++) s.add(in.readUTF());
                    v = s;
                    break;
                }
                default: return null;
            }
            names.put(k, name);
            return new Object[]{name, type, v};
        } catch (Throwable e) {
            return null;
        }
    }

    Object get(String name, char type, Object def) {
        String k = ek(name);
        Object s = raw.contains(k) ? raw.getString(k, null) : null;
        if (s != null) {
            Object[] d = dec(k, s);
            if (d == null || !name.equals(d[0])) return def;
            if ((Character) d[1] != type) throw new ClassCastException(name);
            return d[2];
        }
        if (!raw.contains(name)) return def;
        Object p = raw.getAll().get(name); // 旧版本明文
        if (p == null) return def;
        switch (type) {
            case 's': if (p instanceof String) return p; break;
            case 'i': if (p instanceof Integer) return p; break;
            case 'l': if (p instanceof Long) return p; break;
            case 'f': if (p instanceof Float) return p; break;
            case 'b': if (p instanceof Boolean) return p; break;
            case 'S': if (p instanceof Set) return new HashSet<String>((Set<String>) p); break;
        }
        throw new ClassCastException(name);
    }

    // ── SharedPreferences ───────────────────────────────

    public Map<String, ?> getAll() {
        Map<String, Object> out = new HashMap<String, Object>();
        for (Map.Entry<String, ?> e : raw.getAll().entrySet()) {
            if (isEnc(e.getKey())) {
                Object[] d = dec(e.getKey(), e.getValue());
                if (d != null) out.put((String) d[0], d[2]);
            } else if (!out.containsKey(e.getKey())) out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    public String getString(String key, String def) {
        return (String) get(key, 's', def);
    }

    @SuppressWarnings("unchecked")
    public Set<String> getStringSet(String key, Set<String> def) {
        return (Set<String>) get(key, 'S', def);
    }

    public int getInt(String key, int def) {
        return (Integer) get(key, 'i', def);
    }

    public long getLong(String key, long def) {
        return (Long) get(key, 'l', def);
    }

    public float getFloat(String key, float def) {
        return (Float) get(key, 'f', def);
    }

    public boolean getBoolean(String key, boolean def) {
        return (Boolean) get(key, 'b', def);
    }

    public boolean contains(String key) {
        return raw.contains(ek(key)) || raw.contains(key);
    }

    public Editor edit() {
        return new Ed(raw.edit());
    }

    public void registerOnSharedPreferenceChangeListener(final OnSharedPreferenceChangeListener l) {
        OnSharedPreferenceChangeListener w = new OnSharedPreferenceChangeListener() {
            public void onSharedPreferenceChanged(SharedPreferences p, String k) {
                if (k == null) {
                    l.onSharedPreferenceChanged(E.this, null);
                    return;
                }
                String n = names.get(k);
                if (n == null && k.startsWith(PFX)) {
                    Object[] d = dec(k, raw.getAll().get(k));
                    if (d == null) return;
                    n = (String) d[0];
                }
                l.onSharedPreferenceChanged(E.this, n != null ? n : k);
            }
        };
        synchronized (ls) {
            ls.put(l, w);
        }
        raw.registerOnSharedPreferenceChangeListener(w);
    }

    public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener l) {
        OnSharedPreferenceChangeListener w;
        synchronized (ls) {
            w = ls.remove(l);
        }
        if (w != null) raw.unregisterOnSharedPreferenceChangeListener(w);
    }

    final class Ed implements Editor {
        final Editor r;

        Ed(Editor r) {
            this.r = r;
        }

        Editor put(String name, char type, Object v) {
            if (v == null) return remove(name);
            String k = ek(name);
            r.putString(k, enc(k, name, type, v));
            r.remove(name); // 旧明文条目随写入转成密文
            return this;
        }

        public Editor putString(String key, String v) {
            return put(key, 's', v);
        }

        public Editor putStringSet(String key, Set<String> v) {
            return put(key, 'S', v == null ? null : new HashSet<String>(v));
        }

        public Editor putInt(String key, int v) {
            return put(key, 'i', v);
        }

        public Editor putLong(String key, long v) {
            return put(key, 'l', v);
        }

        public Editor putFloat(String key, float v) {
            return put(key, 'f', v);
        }

        public Editor putBoolean(String key, boolean v) {
            return put(key, 'b', v);
        }

        public Editor remove(String key) {
            r.remove(ek(key));
            r.remove(key);
            return this;
        }

        public Editor clear() {
            r.clear();
            return this;
        }

        public boolean commit() {
            return r.commit();
        }

        public void apply() {
            r.apply();
        }
    }
}
