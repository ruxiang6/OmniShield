package __PKG__;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.view.WindowManager;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 运行时防护（D 类）。检测项与桌面端同名，处置动作：ignore / log / report / warn / block / exit。
 * Root、模拟器、多开、代理在正常用户里也会出现，默认只上报；调试、注入、篡改默认退出（策略可改、服务端可下发覆盖）。
 */
public final class G {
    static final List<JSONObject> events = Collections.synchronizedList(new ArrayList<JSONObject>());
    static final Set<String> fired = Collections.synchronizedSet(new HashSet<String>());
    static final List<JSONObject> queue = Collections.synchronizedList(new ArrayList<JSONObject>());
    static volatile Application app;
    static volatile Activity top;
    static volatile int started;
    static final List<Activity> live = new ArrayList<Activity>();
    static volatile String pendingBlock;
    static JSONObject overrides = new JSONObject();
    /** 云端下发的外挂特征库（BK-079 / 080）：与内置特征合并；本地缓存，下次启动不联网也生效 */
    static JSONObject sigs = new JSONObject();

    static String[] plus(String[] base, String kind) {
        JSONArray a = sigs.optJSONArray(kind);
        if (a == null || a.length() == 0) return base;
        String[] r = new String[base.length + a.length()];
        System.arraycopy(base, 0, r, 0, base.length);
        for (int i = 0; i < a.length(); i++) r[base.length + i] = a.optString(i);
        return r;
    }

    static void loadSigs() {
        try {
            File f = new File(app.getFilesDir(), ".slbsig");
            if (f.exists()) sigs = new JSONObject(read(f.getAbsolutePath()));
        } catch (Throwable ignored) {
        }
    }

    static JSONObject det(String name) {
        try {
            JSONObject o = overrides.optJSONObject(name);
            if (o != null && o.has("action")) return o;
            return L.cfg.getJSONObject("detections").optJSONObject(name);
        } catch (Exception e) {
            return null;
        }
    }

    static String action(String name) {
        JSONObject d = det(name);
        return d == null ? "report" : d.optString("action", "report");
    }

    static String msg(String kind, String code) {
        try {
            String lang = Locale.getDefault().getLanguage().startsWith("zh") ? "zh" : "en";
            JSONObject m = L.cfg.getJSONObject("messages").getJSONObject(lang);
            return m.getString(kind).replace("{code}", code);
        } catch (Exception e) {
            return code;
        }
    }

    /** 诊断日志：只有加固时带 --debug 的测试构建才输出（logcat 标签 SLBShield），用于排查误报 */
    static void dbg(String m) {
        if (L.cfg != null && L.cfg.optBoolean("debug")) android.util.Log.w("SLBShield", m);
    }

    /** 只记录、上报，不处置（加载阶段的完整性失败由 L.fail 统一处置：能提示就提示） */
    static void note(String code, String name, String detail) {
        dbg("note " + code + " " + name + " " + detail);
        if (!fired.add(code + "|" + detail)) return;
        try {
            JSONObject e = new JSONObject();
            e.put("code", code).put("name", name).put("detail", detail).put("action", "block").put("ts", System.currentTimeMillis());
            events.add(e);
            queue.add(e);
        } catch (Exception ignored) {
        }
    }

    static void hit(String code, String name, String detail) {
        String a = action(name);
        dbg("hit " + code + " " + name + " " + detail + " -> " + a);
        if ("ignore".equals(a)) return;
        String key = code + "|" + detail;
        boolean first = fired.add(key);
        if (first) {
            try {
                JSONObject e = new JSONObject();
                e.put("code", code).put("name", name).put("detail", detail).put("action", a).put("ts", System.currentTimeMillis());
                events.add(e);
                if ("report".equals(a) || "warn".equals(a) || "block".equals(a) || "exit".equals(a)) queue.add(e);
            } catch (Exception ignored) {
            }
        }
        if ("exit".equals(a)) die(code);
        else if ("block".equals(a)) block(code);
        else if ("warn".equals(a) && first) warn(code);
    }

    /** 兜底结束：不再走「标记阻断 + 提示界面」 */
    static volatile boolean hard;

    static void die(final String code) {
        // 启动早期（还没有任何界面）：直接结束进程会被系统反复拉起。Android 9+ 改为标记阻断，
        // 组件工厂把要启动的界面换成安全提示界面，由它提示后退出；若一直没有界面（后台拉起），8 秒后兜底结束
        boolean early;
        synchronized (live) {
            early = live.isEmpty();
        }
        if (early && !hard && L.cfg != null && L.blocked == null && (Build.VERSION.SDK_INT >= 28 || (L.base != null && L.blockLoader(L.base)))) {
            L.blocked = code;
            // 兜底：阻断标记晚于业务界面创建（后台检测线程与界面创建并发）时，业务界面已经起来了——立即结束；
            // 8 秒内提示界面一直没出现（后台拉起、无界面）也结束
            Thread t = new Thread(new Runnable() {
                public void run() {
                    for (int i = 0; i < 40 && !B.shown; i++) {
                        boolean biz = false;
                        synchronized (live) {
                            for (Activity a : live) if (!(a instanceof B)) biz = true;
                        }
                        if (biz) break;
                        try {
                            Thread.sleep(200);
                        } catch (InterruptedException ignored) {
                        }
                    }
                    if (B.shown) return;
                    hard = true;
                    die(code);
                }
            });
            t.setDaemon(true);
            t.start();
            return;
        }
        try {
            flush(800);
        } catch (Throwable ignored) {
        }
        // 先移除本应用的任务栈：界面创建过程中直接结束进程，系统会把界面重新拉起，形成「退出 → 重启」循环
        synchronized (live) {
            for (Activity act : live) {
                try {
                    act.finishAndRemoveTask();
                } catch (Throwable ignored) {
                }
            }
        }
        Process.killProcess(Process.myPid());
        System.exit(77);
    }

    static void warn(final String code) {
        final Application a = app;
        if (a == null) return;
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            public void run() {
                Toast.makeText(a, msg("warn", code), Toast.LENGTH_LONG).show();
            }
        });
    }

    /** 阻断：在当前界面弹框说明原因，用户确认后退出；还没有界面时等第一个界面出来再弹 */
    static void block(final String code) {
        pendingBlock = code;
        final Activity t = top;
        if (t == null) {
            if (app == null) die(code); // 连 Application 都没有：无法提示，直接退出
            return;
        }
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            public void run() {
                try {
                    new AlertDialog.Builder(t, android.R.style.Theme_DeviceDefault_Light_Dialog_Alert).setTitle(msg("title", code)).setMessage(msg("block", code)).setCancelable(false)
                            .setPositiveButton("OK", new android.content.DialogInterface.OnClickListener() {
                                public void onClick(android.content.DialogInterface d, int w) {
                                    die(code);
                                }
                            }).show();
                } catch (Throwable e) {
                    die(code);
                }
            }
        });
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            public void run() {
                die(code);
            }
        }, 60000);
    }

    // ── 检测 ─────────────────────────────────────────

    static String read(String path) {
        try {
            StringBuilder s = new StringBuilder();
            BufferedReader r = new BufferedReader(new FileReader(path));
            String l;
            while ((l = r.readLine()) != null) s.append(l).append('\n');
            r.close();
            return s.toString();
        } catch (Exception e) {
            return "";
        }
    }

    static String prop(String k) {
        try {
            Class<?> c = Class.forName("android.os.SystemProperties");
            return (String) c.getMethod("get", String.class).invoke(null, k);
        } catch (Exception e) {
            return "";
        }
    }

    static boolean exists(String... paths) {
        for (String p : paths) if (new File(p).exists()) return true;
        return false;
    }

    /** 业务代码加载前就做的检测（同步） */
    static void preflight(ApplicationInfo ai) {
        if ((ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) hit("D06", "integrity", "debuggable");
        debuggerCheck();
        injectionCheck();
    }

    static void debuggerCheck() {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) hit("D01", "debugger", "jdwp");
        String st = read("/proc/self/status");
        int i = st.indexOf("TracerPid:");
        if (i >= 0) {
            String v = st.substring(i + 10, st.indexOf('\n', i)).trim();
            if (!"0".equals(v)) hit("D01", "debugger", "tracer:" + v);
        }
    }

    static void injectionCheck() {
        String maps = read("/proc/self/maps").toLowerCase(Locale.ROOT);
        for (String k : plus(new String[]{"frida", "gum-js", "gadget", "linjector", "substrate", "xposed", "lspd", "lsposed", "edxp", "riru", "zygisk", "dobby", "sandhook", "epic"}, "inject")) {
            if (maps.contains(k)) {
                hit("D03", "injection", "maps:" + k);
                break;
            }
        }
        // Frida 的工作线程名
        File[] tasks = new File("/proc/self/task").listFiles();
        if (tasks != null)
            for (File t : tasks) {
                String c = read(t.getPath() + "/comm").trim();
                if (c.equals("gum-js-loop") || c.equals("gmain") || c.equals("pool-frida") || c.startsWith("frida")) {
                    hit("D03", "injection", "thread:" + c);
                    break;
                }
            }
        try {
            ClassLoader sys = ClassLoader.getSystemClassLoader();
            for (String k : new String[]{"de.robv.android.xposed.XposedBridge", "de.robv.android.xposed.XposedHelpers", "org.lsposed.lspd.core.Main"}) {
                try {
                    Class.forName(k, false, sys);
                    hit("D03", "injection", "class:" + k);
                    break;
                } catch (ClassNotFoundException ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        for (StackTraceElement e : new Throwable().getStackTrace()) {
            String c = e.getClassName();
            if (c.contains("xposed") || c.contains("LSPHooker") || c.contains("com.saurik.substrate")) {
                hit("D05", "hook", "stack:" + c);
                break;
            }
        }
    }

    static void rootCheck() {
        if (exists(plus(new String[]{"/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sbin/su", "/vendor/bin/su", "/su/bin/su", "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
                "/system/app/Superuser.apk", "/data/adb/magisk", "/sbin/.magisk", "/data/adb/ksu", "/data/adb/ap", "/cache/.disable_magisk"}, "rootfiles")))
            hit("D13", "root", "file");
        else if (Build.TAGS != null && Build.TAGS.contains("test-keys")) hit("D13", "root", "test-keys");
        else if ("0".equals(prop("ro.secure")) || "1".equals(prop("ro.debuggable")) && !"user".equals(Build.TYPE)) hit("D13", "root", "props");
    }

    /**
     * 云手机识别（D-19 / BK-079）：容器化运行的 Android（云手机、群控）。强特征：进程 cgroup 里有 docker / lxc / kubepods，
     * 或硬件 / 主板属性带 redroid、cloud、vphone、armcloud、anbox；弱特征同时满足（无传感器 + 无摄像头 + 电量恒 100% 且在充电）也判定
     */
    static void cloudPhoneCheck() {
        if (app == null || det("cloudPhone") == null) return;
        try {
            String cg = (readText("/proc/self/cgroup") + readText("/proc/1/cgroup")).toLowerCase(Locale.ROOT);
            if (cg.contains("docker") || cg.contains("lxc") || cg.contains("kubepods") || cg.contains("containerd")) {
                hit("D20", "cloudPhone", "cgroup");
                return;
            }
            String hw = (Build.HARDWARE + "|" + Build.BOARD + "|" + Build.PRODUCT + "|" + prop("ro.boot.hardware") + "|" + prop("ro.hardware") + "|" + Build.FINGERPRINT).toLowerCase(Locale.ROOT);
            for (String k : plus(new String[]{"redroid", "cloudphone", "cloud_phone", "vphone", "armcloud", "anbox", "waydroid"}, "cloudphone")) {
                if (hw.contains(k)) {
                    hit("D20", "cloudPhone", k);
                    return;
                }
            }
            android.hardware.SensorManager sm = (android.hardware.SensorManager) app.getSystemService(Context.SENSOR_SERVICE);
            int sensors = sm == null ? 0 : sm.getSensorList(android.hardware.Sensor.TYPE_ALL).size();
            int cams = 0;
            try {
                android.hardware.camera2.CameraManager cm = (android.hardware.camera2.CameraManager) app.getSystemService(Context.CAMERA_SERVICE);
                cams = cm == null ? 0 : cm.getCameraIdList().length;
            } catch (Throwable ignored) {
            }
            android.content.Intent b = app.registerReceiver(null, new android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED));
            boolean full = b != null && b.getIntExtra("level", -1) == b.getIntExtra("scale", 100) && b.getIntExtra("plugged", 0) != 0;
            if (sensors < 3 && cams == 0 && full) hit("D20", "cloudPhone", "s" + sensors + "c" + cams + "b100");
        } catch (Throwable ignored) {
        }
    }

    static String readText(String path) {
        try {
            BufferedReader r = new BufferedReader(new FileReader(path));
            StringBuilder sb = new StringBuilder();
            String l;
            while ((l = r.readLine()) != null) sb.append(l).append('\n');
            r.close();
            return sb.toString();
        } catch (Throwable e) {
            return "";
        }
    }

    static void emulatorCheck() {
        String fp = (Build.FINGERPRINT + "|" + Build.MODEL + "|" + Build.MANUFACTURER + "|" + Build.HARDWARE + "|" + Build.PRODUCT + "|" + Build.BOARD).toLowerCase(Locale.ROOT);
        boolean emu = fp.contains("generic") || fp.contains("emulator") || fp.contains("sdk_gphone") || fp.contains("android sdk built for") || fp.contains("goldfish") || fp.contains("ranchu")
                || fp.contains("vbox") || fp.contains("nox") || fp.contains("ttvm") || fp.contains("mumu") || fp.contains("ldplayer") || fp.contains("bluestacks")
                || "1".equals(prop("ro.kernel.qemu")) || !prop("ro.boot.qemu").isEmpty() || exists("/dev/qemu_pipe", "/dev/socket/qemud", "/system/lib/libc_malloc_debug_qemu.so", "/system/bin/nox-prop", "/system/bin/microvirt-prop");
        if (!emu) return;
        // 白名单（GM-094）：官方 / 合作模拟器按关键词放行（匹配型号、厂商、指纹等），只记日志不处置
        JSONObject d = det("emulator");
        JSONArray allow = d == null ? null : d.optJSONArray("allow");
        if (allow != null) for (int i = 0; i < allow.length(); i++) {
            String k = allow.optString(i).toLowerCase(Locale.ROOT);
            if (k.length() > 0 && fp.contains(k)) {
                dbg("emulator allowed " + k);
                return;
            }
        }
        hit("D08", "emulator", Build.MODEL);
    }

    static void multiOpenCheck(ApplicationInfo ai) {
        String dd = ai.dataDir == null ? "" : ai.dataDir;
        int user = Process.myUid() / 100000;
        boolean normal = dd.equals("/data/data/" + ai.packageName) || dd.equals("/data/user/" + user + "/" + ai.packageName) || dd.startsWith("/data/user_de/");
        if (!normal) hit("D14", "multiOpen", "dataDir");
        String maps = read("/proc/self/maps");
        for (String k : plus(new String[]{"io.va.exposed", "com.lbe.parallel", "com.excelliance", "com.bly.dkplat", "virtualapp", "com.qihoo.magic", "dkmodel"}, "multiopen")) {
            if (maps.contains(k)) {
                hit("D14", "multiOpen", k);
                break;
            }
        }
    }

    /**
     * 全文件完整性（BK-014 / C-05）：加固时记录 APK 内每个文件的 CRC32 + 大小，清单 / DEX / 资源表 / assets / SO / H5 / JS 另记 SHA-256，
     * 加密存进 assets（密钥来自壳内种子）。运行时逐项比对，文件被改、被删、被加（如注入 DEX / SO）都算篡改。META-INF（签名、渠道标记）不参与。
     */
    static void fileCheck(ApplicationInfo ai) {
        if (L.cfg == null || !L.cfg.optBoolean("fi", true)) return; // AAB 模式不带全文件清单
        java.util.zip.ZipFile z = null;
        try {
            z = new java.util.zip.ZipFile(ai.sourceDir);
            byte[] blob = L.readEntry(z, "assets/" + L.IDX_NAME);
            if (blob == null) {
                hit("D06", "integrity", "idx-missing");
                return;
            }
            byte[] k = L.hkdf(L.sha256(L.SEED), L.sha256(L.IDX_NAME.getBytes("UTF-8")), "slb-android/idx");
            byte[] raw = L.gcm(k, blob, L.IDX_NAME);
            java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
            inf.setInput(raw);
            java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                o.write(buf, 0, n);
            }
            JSONObject idx = new JSONObject(new String(o.toByteArray(), "UTF-8"));
            Set<String> seen = new HashSet<String>();
            java.util.Enumeration<? extends java.util.zip.ZipEntry> en = z.entries();
            while (en.hasMoreElements()) {
                java.util.zip.ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.startsWith("META-INF/") || n.equals("assets/" + L.IDX_NAME) || e.isDirectory()) continue;
                JSONArray r = idx.optJSONArray(n);
                if (r == null) {
                    hit("D06", "integrity", "added:" + n);
                    return;
                }
                seen.add(n);
                if (r.optLong(0) != e.getCrc() || r.optLong(1) != e.getSize()) {
                    hit("D06", "integrity", "changed:" + n);
                    return;
                }
                String h = r.optString(2, "");
                if (h.length() > 0) {
                    java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
                    InputStream in = z.getInputStream(e);
                    int c;
                    while ((c = in.read(buf)) > 0) md.update(buf, 0, c);
                    in.close();
                    if (!h.equals(L.hex(md.digest()))) {
                        hit("D06", "integrity", "hash:" + n);
                        return;
                    }
                }
            }
            java.util.Iterator<String> it = idx.keys();
            while (it.hasNext()) {
                String n = it.next();
                if (!seen.contains(n)) {
                    hit("D06", "integrity", "removed:" + n);
                    return;
                }
            }
            dbg("fileCheck ok " + seen.size());
        } catch (Throwable e) {
            hit("D06", "integrity", "idx-bad");
        } finally {
            try {
                if (z != null) z.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 无障碍服务滥用（BK-078）：远控木马、自动点击 / 抢单外挂、读屏窃密都靠无障碍服务。
     * 已开启的无障碍服务里有非系统应用、且不在白名单（detections.accessibility.allow）里的即命中；读屏软件等可加白名单。
     */
    static void accessibilityCheck() {
        if (app == null || det("accessibility") == null) return;
        try {
            android.view.accessibility.AccessibilityManager am = (android.view.accessibility.AccessibilityManager) app.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am == null || !am.isEnabled()) return;
            JSONArray allow = det("accessibility").optJSONArray("allow");
            for (android.accessibilityservice.AccessibilityServiceInfo i : am.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                if (i.getResolveInfo() == null || i.getResolveInfo().serviceInfo == null) continue;
                ApplicationInfo ai = i.getResolveInfo().serviceInfo.applicationInfo;
                String pkg = i.getResolveInfo().serviceInfo.packageName;
                if (ai != null && (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) continue;
                if (pkg.equals(app.getPackageName())) continue;
                boolean ok = false;
                for (int k = 0; allow != null && k < allow.length(); k++) if (pkg.equals(allow.optString(k))) ok = true;
                if (!ok) {
                    hit("D16", "accessibility", pkg);
                    return;
                }
            }
        } catch (Throwable ignored) {
        }
    }

    /** 投屏 / 外接显示（BK-078 屏幕共享）：除主屏外还有其他显示器（无线投屏、Miracast、外接屏、部分录屏方案） */
    static void screenShareCheck() {
        if (app == null) return;
        try {
            android.hardware.display.DisplayManager dm = (android.hardware.display.DisplayManager) app.getSystemService(Context.DISPLAY_SERVICE);
            if (dm == null) return;
            for (android.view.Display d : dm.getDisplays()) {
                if (d.getDisplayId() == android.view.Display.DEFAULT_DISPLAY) continue;
                hit("D17", "screenShare", "display:" + d.getName());
                return;
            }
        } catch (Throwable ignored) {
        }
    }

    /** 远程控制软件（BK-078）：装有远控被控端（TeamViewer QuickSupport、AnyDesk、向日葵、ToDesk 等），配合无障碍 / 投屏即可远程操作手机银行。只看已安装（清单里按包名声明了 queries） */
    static final String[] REMOTE = {"com.teamviewer.quicksupport.market", "com.teamviewer.host.market", "com.anydesk.anydeskandroid", "com.oray.sunlogin", "com.oray.sunlogin.control", "youqu.android.todesk", "com.rustdesk.rustdesk", "com.splashtop.streamer.csrs", "com.splashtop.sos", "com.awesun.control", "com.aweray.remotecontrol"};

    static void remoteControlCheck() {
        if (app == null || det("remoteControl") == null) return;
        android.content.pm.PackageManager pm = app.getPackageManager();
        for (String p : plus(REMOTE, "remote")) {
            try {
                pm.getPackageInfo(p, 0);
                hit("D19", "remoteControl", p);
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    /** 内存修改 / 破解工具（BK-020）：GameGuardian、GameKiller、烧饼修改器、八门神器 / SB 修改器、葫芦侠修改器、Lucky Patcher 等已安装即上报（清单里按包名声明了 queries） */
    static final String[] MEMTOOL = {"catch_.me_.if_.you_.can_", "cn.maocai.gamekiller", "cn.maocai.gameki11er", "com.cih.game_cih", "com.cih.gamecih", "com.cih.gamecih2", "org.sbtools.gamehack", "com.huluxia.gametools", "com.chelpus.lackypatch", "com.dimonvideo.luckypatcher", "com.android.vending.billing.InAppBillingService.LACK", "com.android.vending.billing.InAppBillingService.LOCK", "com.android.vending.billing.InAppBillingService.CLON", "com.xmodgame", "com.zhangkongapp.joke.bamenshenqi"};

    /** 脚本 / 连点器（GM-096）：按键精灵、触动精灵、叉叉助手、自动精灵、各类自动连点器等已安装即命中 D22；云端特征 autoclick 可追加 */
    static final String[] ACLICK = {"com.cyjh.mobileanjian", "com.cyjh.mobileanjianen", "com.touchsprite.android", "com.xxAssistant", "com.zdanjian.zdanjian", "com.truedevelopersstudio.automatictap.autoclicker"};

    static void autoClickerCheck() {
        if (app == null || det("autoClicker") == null) return;
        android.content.pm.PackageManager pm = app.getPackageManager();
        for (String p : plus(ACLICK, "autoclick")) {
            try {
                pm.getPackageInfo(p, 0);
                hit("D22", "autoClicker", p);
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 触摸来源（GM-096）：无障碍 dispatchGesture 生成的手势（FLAG_IS_GENERATED_GESTURE）、adb / 脚本注入的事件（工具类型 UNKNOWN 或设备号 ≤ 0）不是真实手指；
     * 有 root 直接写内核输入设备的脚本与真实触摸无法区分（只能靠已安装脚本工具检测与服务端行为分析）；
     * 包一层 Window.Callback 只观察、不改变分发
     */
    static void watchTouches(final Activity act) {
        if (det("autoClicker") == null) return;
        try {
            final android.view.Window w = act.getWindow();
            final android.view.Window.Callback orig = w.getCallback();
            if (orig == null || java.lang.reflect.Proxy.isProxyClass(orig.getClass())) return;
            Object px = java.lang.reflect.Proxy.newProxyInstance(G.class.getClassLoader(), new Class<?>[] {android.view.Window.Callback.class}, new java.lang.reflect.InvocationHandler() {
                public Object invoke(Object o, java.lang.reflect.Method m, Object[] a) throws Throwable {
                    if (a != null && a.length == 1 && a[0] instanceof android.view.MotionEvent && "dispatchTouchEvent".equals(m.getName())) {
                        android.view.MotionEvent e = (android.view.MotionEvent) a[0];
                        if (e.getActionMasked() == android.view.MotionEvent.ACTION_DOWN) {
                            if ((e.getFlags() & 0x8) != 0) hit("D22", "autoClicker", "a11y-gesture");
                            // 真实触摸屏事件工具类型为 FINGER / STYLUS；adb input、Instrumentation / MotionEvent.obtain 合成的事件为 UNKNOWN（Android 10 的 input 命令会借用真实设备号，不能只看设备号）
                            else if (e.getToolType(0) == android.view.MotionEvent.TOOL_TYPE_UNKNOWN || e.getDeviceId() <= 0) hit("D22", "autoClicker", "injected-touch");
                            else {
                                dbg("touch real " + (int) e.getRawX() + "," + (int) e.getRawY() + " " + e.getEventTime()); // 每行内容不同，logd 不会把连续相同的行合并
                                rhythm(e.getEventTime(), e.getRawX(), e.getRawY());
                            }
                        }
                    }
                    try {
                        return m.invoke(orig, a);
                    } catch (java.lang.reflect.InvocationTargetException ite) {
                        throw ite.getCause();
                    }
                }
            });
            w.setCallback((android.view.Window.Callback) px);
        } catch (Throwable ignored) {
        }
    }

    /**
     * 点击节奏（GM-117 行为异常）：root 级连点器直接写内核触摸设备，事件和真实手指一样（工具类型、设备号都正常），但节奏机械——
     * 最近 16 次按下全部落在 2 像素以内、且间隔的变异系数（标准差 / 均值）< 0.12 即命中 D22 rhythm。
     * 真人连点同一个按钮，手指坐标也会抖动好几个像素，间隔变异系数通常 > 0.2
     */
    static final long[] tapT = new long[16];
    static final float[] tapX = new float[16], tapY = new float[16];
    static int tapN;
    static synchronized void rhythm(long t, float x, float y) {
        int i = tapN++ % 16;
        tapT[i] = t;
        tapX[i] = x;
        tapY[i] = y;
        if (tapN < 16) return;
        float x0 = tapX[0], y0 = tapY[0];
        for (int k = 1; k < 16; k++) if (Math.abs(tapX[k] - x0) > 2 || Math.abs(tapY[k] - y0) > 2) return;
        long[] ts = tapT.clone();
        java.util.Arrays.sort(ts);
        double sum = 0, sq = 0;
        for (int k = 1; k < 16; k++) sum += ts[k] - ts[k - 1];
        double mean = sum / 15;
        if (mean <= 0) return;
        for (int k = 1; k < 16; k++) sq += (ts[k] - ts[k - 1] - mean) * (ts[k] - ts[k - 1] - mean);
        double cv = Math.sqrt(sq / 15) / mean;
        if (cv < 0.12) {
            hit("D22", "autoClicker", String.format(Locale.US, "rhythm cv=%.3f interval=%.0fms", cv, mean));
            tapN = 0;
        }
    }

    static void memoryToolCheck() {
        if (app == null || det("memoryTool") == null) return;
        android.content.pm.PackageManager pm = app.getPackageManager();
        for (String p : plus(MEMTOOL, "memtool")) {
            try {
                pm.getPackageInfo(p, 0);
                hit("D21", "memoryTool", p);
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 反抓帧（GM-102）：GPU 抓帧 / 图形调试工具能截下每一帧的全部绘制调用、贴图、着色器与模型（美术资源、透视外挂的分析入口）。
     *   · 进程里出现抓帧库：RenderDoc、Android GPU Inspector / GAPID（gapii）、ARM Mali Graphics Debugger、各类 Vulkan / GLES 抓帧层
     *   · 系统对本应用开启了 GPU 调试层（开发者选项「GPU 调试层」：enable_gpu_debug_layers + gpu_debug_app = 本应用，AGI / RenderDoc 都靠它注入）
     *   · 系统属性 debug.gles.layers / debug.vulkan.layers 设了图层（root 设备全局注入）
     */
    static final String[] CAPLIBS = {"renderdoc", "libgapii", "gapid", "libvklayer_agi", "libgles_mgd", "libmgd", "libvklayer_gles_renderdoc", "libvklayer_mgd", "libvklayer_capture"};
    static void frameCaptureCheck() {
        if (app == null || det("frameCapture") == null) return;
        try {
            android.content.ContentResolver cr = app.getContentResolver();
            if (app.getPackageName().equals(android.provider.Settings.Global.getString(cr, "gpu_debug_app")) && android.provider.Settings.Global.getInt(cr, "enable_gpu_debug_layers", 0) == 1) {
                String l = android.provider.Settings.Global.getString(cr, "gpu_debug_layers");
                String g = android.provider.Settings.Global.getString(cr, "gpu_debug_layers_gles");
                hit("D24", "frameCapture", "gpu-debug-layers:" + (l == null ? "" : l) + (g == null ? "" : "|" + g));
                return;
            }
        } catch (Throwable ignored) {
        }
        for (String k : new String[] {"debug.gles.layers", "debug.vulkan.layers"}) {
            String v = prop(k);
            if (v != null && v.length() > 0) {
                hit("D24", "frameCapture", k + "=" + v);
                return;
            }
        }
        String maps = read("/proc/self/maps");
        if (maps == null) return;
        String m = maps.toLowerCase(Locale.US);
        for (String c : plus(CAPLIBS, "framecap")) {
            if (m.contains(c.toLowerCase(Locale.US))) {
                hit("D24", "frameCapture", "lib:" + c);
                return;
            }
        }
    }

    /** USB 调试（BK-029）：开发者选项里的 USB 调试处于开启状态 */
    static void usbDebugCheck() {
        if (app == null) return;
        try {
            if (android.provider.Settings.Global.getInt(app.getContentResolver(), "adb_enabled", 0) == 1) hit("D18", "usbDebug", "adb_enabled");
        } catch (Throwable ignored) {
        }
    }

    static byte[] soSpec;
    static String[] soNames;

    /** 应用 SO 防 Hook（BK-013）：加壳 SO 的代码在内存里被改（inline hook / 补丁）即命中 */
    static void soHookCheck() {
        try {
            if (soSpec == null) {
                JSONArray a = L.cfg.optJSONArray("soHash");
                if (a == null) return;
                String abi = N.a();
                java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
                java.util.ArrayList<String> names = new java.util.ArrayList<>();
                for (int i = 0; i < a.length(); i++) {
                    JSONObject x = a.getJSONObject(i);
                    if (!abi.equals(x.optString("abi"))) continue;
                    byte[] nm = x.getString("name").getBytes("UTF-8");
                    o.write(nm.length);
                    o.write(nm);
                    long off = x.getLong("off"), size = x.getLong("size");
                    for (int k = 0; k < 4; k++) o.write((int) (off >>> (8 * k)));
                    for (int k = 0; k < 4; k++) o.write((int) (size >>> (8 * k)));
                    String h = x.getString("hash");
                    for (int k = 0; k < 32; k++) o.write(Integer.parseInt(h.substring(k * 2, k * 2 + 2), 16));
                    names.add(x.getString("name"));
                }
                soSpec = o.toByteArray();
                soNames = names.toArray(new String[0]);
            }
            if (soSpec.length == 0) return;
            int r = N.t(soSpec);
            if (r > 0) hit("D05", "hook", "so:" + soNames[r - 1]);
        } catch (Throwable ignored) {
        }
    }

    /** 原生层检测（系统调用直接发起，不经过可被 hook 的 libc / Java API） */
    static void nativeCheck() {
        if (!N.ok) return;
        if (L.cfg != null && L.cfg.optBoolean("debug") && L.cfg.has("fx")) {
            try {
                byte[] q = new byte[16];
                int st = N.x(q);
                java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(q).order(java.nio.ByteOrder.LITTLE_ENDIAN);
                dbg("fx state " + st + " dbg midx=" + b.getInt(0) + " off=" + b.getInt(4) + " byMidx.off=" + b.getInt(8) + " byOff.midx=" + b.getInt(12));
            } catch (Throwable ignored) {
            }
        }
        try {
            int f = N.e();
            if ((f & 1) != 0) hit("D01", "debugger", "native-tracer");
            if ((f & 2) != 0) hit("D03", "injection", "native-maps");
            if ((f & 4) != 0) hit("D03", "injection", "native-thread");
            if ((f & 8) != 0) hit("D05", "hook", "libc-inline");
            soHookCheck();
        } catch (Throwable ignored) {
        }
    }

    /** SO 落地即删：盯着 /proc/self/maps，SO 一被加载就删除磁盘上的解密文件；全部加载后删除目录 */
    static void soWatcher() {
        final String dirPath = L.soDirPath;
        if (dirPath == null) return;
        Thread t = new Thread(new Runnable() {
            public void run() {
                File dir = new File(dirPath);
                long start = SystemClock.uptimeMillis();
                while (true) {
                    String[] left = dir.list();
                    if (left == null) return;
                    // 全部加载并删除后：删目录、结束线程（不再常驻读 maps）
                    if (left.length == 0) {
                        dir.delete();
                        dbg("so watcher done");
                        return;
                    }
                    String maps = read("/proc/self/maps");
                    for (String f : left) {
                        File x = new File(dir, f);
                        // maps 里是真实路径（/data/data/…），dataDir 可能是 /data/user/0/… 的链接：按「随机目录名/文件名」匹配
                        if (maps != null && maps.contains("/" + dir.getName() + "/" + f)) {
                            x.delete();
                            dbg("so unlinked " + f);
                        }
                    }
                    // 退避：启动期加载最密集，越往后越少有新 SO 加载；有的 SO 可能一直不加载（按需功能），不能一直 100 ms 轮询
                    //（大应用的 maps 有上千行，100 ms 一次约占单核 4%）。最迟 5 秒内删掉后加载的 SO
                    long age = SystemClock.uptimeMillis() - start;
                    try {
                        Thread.sleep(age < 3000 ? 100 : age < 30000 ? 300 : age < 120000 ? 1000 : 5000);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "pool-3-thread-1");
        t.setDaemon(true);
        t.start();
    }

    static void proxyCheck() {
        String h = System.getProperty("http.proxyHost");
        if (h != null && !h.isEmpty()) hit("D09", "proxy", "http.proxyHost");
        try {
            for (NetworkInterface n : Collections.list(NetworkInterface.getNetworkInterfaces()))
                if (n.isUp() && (n.getName().startsWith("tun") || n.getName().startsWith("ppp") || n.getName().startsWith("pptp"))) {
                    hit("D09", "proxy", "vpn:" + n.getName());
                    break;
                }
        } catch (Exception ignored) {
        }
    }

    static void fridaPortCheck() {
        for (int port : new int[]{27042, 27043}) {
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress("127.0.0.1", port), 300);
                s.close();
                hit("D04", "fridaPort", String.valueOf(port));
            } catch (Exception ignored) {
            }
        }
        if (exists("/data/local/tmp/frida-server", "/data/local/tmp/re.frida.server")) hit("D04", "fridaPort", "file");
    }

    static long baseWall, baseKern;

    /**
     * 防变速器（BK-023）：应用看到的时间（System.currentTimeMillis，变速器在进程内 hook 的对象）与内核写文件时打的修改时间比对，
     * 速率偏离 30% 即命中。两者同为墙上时间：用户手动改时间、网络校时时一起变，不会误报
     */
    static void speedCheck() {
        if (app == null) return;
        long w, k;
        try {
            File f = new File(app.getFilesDir(), ".slbclk");
            FileOutputStream o = new FileOutputStream(f);
            o.write(1);
            o.close();
            w = System.currentTimeMillis();
            k = f.lastModified();
        } catch (Throwable e) {
            return;
        }
        if (baseWall != 0) {
            long dw = w - baseWall, dk = k - baseKern;
            if (dk >= 10000) {
                double r = (double) dw / dk;
                if (r > 1.3 || r < 0.7) hit("D12", "speedHack", String.format(java.util.Locale.US, "%.2f", r));
            } else return;
        }
        baseWall = w;
        baseKern = k;
    }

    static long[] clk0;

    /** 一次采样：0..2 系统调用 REALTIME / MONOTONIC / BOOTTIME，3..5 libc 同三种，6 currentTimeMillis，7 nanoTime，8 elapsedRealtimeNanos，9 uptimeMillis（纳秒） */
    static long[] clkSample() {
        long[] o = new long[10];
        if (N.c(o) != 0) return null;
        o[6] = System.currentTimeMillis() * 1000000L;
        o[7] = System.nanoTime();
        o[8] = SystemClock.elapsedRealtimeNanos();
        o[9] = SystemClock.uptimeMillis() * 1000000L;
        return o;
    }

    /**
     * 防变速（GM-092）多时钟源比对：变速器在进程内 hook libc / vDSO 的 clock_gettime、gettimeofday（或改 Java 时钟），
     * 原生核心经系统调用直接读的内核时钟不受影响。同一时钟（墙上 / 单调 / 含休眠）两条路径的走速比，偏离 8% 即命中。
     * 比的是同一种时钟，用户改系统时间、设备休眠时两边一起变，不误报；间隔不足 10 秒不判断
     */
    static void clockCheck() {
        if (!N.ok) return;
        long[] c;
        try {
            c = clkSample();
        } catch (Throwable e) {
            return;
        }
        if (c == null) return;
        if (clk0 == null) {
            clk0 = c;
            return;
        }
        long base = c[1] - clk0[1];
        if (base < 10000000000L) return;
        // [被检路径, 对照的系统调用时钟, 名称]
        int[][] pairs = {{3, 0}, {4, 1}, {5, 2}, {6, 0}, {7, 1}, {8, 2}, {9, 1}};
        String[] names = {"libc-realtime", "libc-monotonic", "libc-boottime", "java-wall", "java-nano", "java-elapsed", "java-uptime"};
        StringBuilder bad = new StringBuilder();
        double worst = 1;
        for (int i = 0; i < pairs.length; i++) {
            int a = pairs[i][0], b = pairs[i][1];
            if (c[a] < 0 || clk0[a] < 0 || c[b] < 0 || clk0[b] < 0) continue;
            long db = c[b] - clk0[b];
            if (db < 10000000000L) continue;
            double r = (double) (c[a] - clk0[a]) / db;
            if (r > 1.08 || r < 0.92) {
                if (bad.length() > 0) bad.append(',');
                bad.append(names[i]);
                if (Math.abs(r - 1) > Math.abs(worst - 1)) worst = r;
            }
        }
        if (bad.length() > 0) hit("D12", "speedHack", "clock " + bad + " " + String.format(Locale.US, "%.2f", worst));
        clk0 = c;
    }

    // ── 生命周期：防截屏、阻断弹窗挂到界面上 ─────────────────────────

    static void attach(Application a) {
        app = a;
        loadSigs();
        soWatcher();
        a.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            public void onActivityCreated(Activity act, Bundle b) {
                synchronized (live) {
                    live.add(act);
                }
                watchTouches(act);
                JSONObject sc = det("screenCapture");
                if (sc != null && sc.optBoolean("protectWindows")) act.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                JSONObject hj = L.cfg.optJSONObject("hijack");
                if (hj != null && hj.optBoolean("overlay", true)) {
                    // 防点击劫持：界面被其他应用的悬浮窗遮挡时不接收触摸；Android 12+ 直接隐藏其他应用的悬浮窗（需 HIDE_OVERLAY_WINDOWS，加固时已加入清单）
                    try {
                        act.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
                    } catch (Throwable ignored) {
                    }
                    if (Build.VERSION.SDK_INT >= 31) {
                        try {
                            act.getWindow().getClass().getMethod("setHideOverlayWindows", boolean.class).invoke(act.getWindow(), true);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }

            public void onActivityStarted(Activity act) {
                started++;
            }

            public void onActivityResumed(Activity act) {
                top = act;
                if (pendingBlock != null) block(pendingBlock);
            }

            public void onActivityPaused(Activity act) {
                if (top == act) top = null;
            }

            public void onActivityStopped(Activity act) {
                started = Math.max(0, started - 1);
                // 防界面劫持：应用整体退到后台（不是旋转屏幕、不是正常退出）时提示用户，防止钓鱼界面冒充本应用
                JSONObject hj = L.cfg.optJSONObject("hijack");
                if (started == 0 && hj != null && hj.optBoolean("notice", true) && !act.isChangingConfigurations() && !act.isFinishing()) {
                    try {
                        String lang = Locale.getDefault().getLanguage().startsWith("zh") ? "zh" : "en";
                        CharSequence label = act.getApplicationInfo().loadLabel(act.getPackageManager());
                        Toast.makeText(act.getApplicationContext(), hj.optString(lang, "{app}").replace("{app}", label), Toast.LENGTH_LONG).show();
                        dbg("hijack notice");
                    } catch (Throwable ignored) {
                    }
                }
            }

            public void onActivitySaveInstanceState(Activity act, Bundle b) {
            }

            public void onActivityDestroyed(Activity act) {
                synchronized (live) {
                    live.remove(act);
                }
            }
        });
        final Application fa = a;
        Thread t = new Thread(new Runnable() {
            public void run() {
                try {
                    Thread.sleep(1500);
                } catch (InterruptedException ignored) {
                }
                ApplicationInfo ai = fa.getApplicationInfo(); // 工厂路径下 attach 时还没有 Context，延后获取
                fileCheck(ai);
                rootCheck();
                emulatorCheck();
                multiOpenCheck(ai);
                proxyCheck();
                fridaPortCheck();
                accessibilityCheck();
                screenShareCheck();
                usbDebugCheck();
                remoteControlCheck();
                memoryToolCheck();
                autoClickerCheck();
                cloudPhoneCheck();
                frameCaptureCheck();
                nativeCheck();
                clockCheck();
                pullPolicy();
                attest();
                if (L.cfg.optBoolean("token")) itFetch(); // 完整性令牌：启动后先取一张
                int tick = 0;
                int interval = L.cfg.optInt("intervalSeconds", 15);
                while (true) {
                    try {
                        Thread.sleep(interval * 1000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    tick++;
                    debuggerCheck();
                    speedCheck();
                    clockCheck();
                    if (tick % 4 == 0) {
                        injectionCheck();
                        fridaPortCheck();
                        accessibilityCheck();
                        screenShareCheck();
                        frameCaptureCheck();
                        nativeCheck();
                        flush(5000);
                    }
                    if (tick % 240 == 0) pullPolicy();
                    if (tick % Math.max(1, 21600 / Math.max(1, interval)) == 0) attest(); // 每 6 小时复证一次
                }
            }
        }, "pool-2-thread-1");
        t.setDaemon(true);
        t.start();
    }

    // ── 服务端（响应带 ECDSA P-256 签名 + 随机数回显，验签通过才采信） ─────────

    /** 上报用的 Context：应用已起来用 Application；阻断 / 预检失败时（业务 Application 没创建）退回壳的 base Context */
    static android.content.Context ctx() {
        return app != null ? app : L.base;
    }

    static String device() {
        try {
            String id = android.provider.Settings.Secure.getString(ctx().getContentResolver(), "android_id");
            return L.hex(L.sha256(("slb-shield-dev|" + id).getBytes("UTF-8"))).substring(0, 32);
        } catch (Exception e) {
            return "";
        }
    }

    private static javax.net.ssl.SSLSocketFactory tlsF;

    /**
     * 风控通道 TLS（E-08）：配置了客户端证书（mtlsP12）时做双向认证；配置了服务端 CA（ca）时只信任该 CA 签发的服务端证书。
     * 都没配置返回 null（用系统默认信任）
     */
    static synchronized javax.net.ssl.SSLSocketFactory tls(JSONObject server) {
        if (tlsF != null) return tlsF;
        String p12 = server.optString("mtlsP12", ""), ca = server.optString("ca", "");
        if (p12.isEmpty() && ca.isEmpty()) return null;
        try {
            javax.net.ssl.KeyManager[] km = null;
            if (!p12.isEmpty()) {
                char[] pw = server.optString("mtlsPass", "").toCharArray();
                java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
                ks.load(new java.io.ByteArrayInputStream(android.util.Base64.decode(p12, 0)), pw);
                javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, pw);
                km = kmf.getKeyManagers();
            }
            javax.net.ssl.TrustManager[] tm = null;
            if (!ca.isEmpty()) {
                java.security.KeyStore ts = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
                ts.load(null, null);
                int i = 0;
                for (java.security.cert.Certificate x : java.security.cert.CertificateFactory.getInstance("X.509").generateCertificates(new java.io.ByteArrayInputStream(ca.getBytes("UTF-8")))) ts.setCertificateEntry("ca" + i++, x);
                javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ts);
                tm = tmf.getTrustManagers();
            }
            javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
            ctx.init(km, tm, null);
            tlsF = ctx.getSocketFactory();
            return tlsF;
        } catch (Throwable e) {
            dbg("tls " + e);
            return null;
        }
    }

    /** 安装来源（哪个应用市场装的）：盗版监测按渠道定位被重打包的安装包 */
    static String installer() {
        try {
            String p;
            if (Build.VERSION.SDK_INT >= 30) {
                android.content.pm.InstallSourceInfo i = ctx().getPackageManager().getInstallSourceInfo(ctx().getPackageName());
                p = i.getInstallingPackageName();
                if (p == null) p = i.getInitiatingPackageName();
            } else p = ctx().getPackageManager().getInstallerPackageName(ctx().getPackageName());
            return p == null ? "" : p;
        } catch (Throwable e) {
            return "";
        }
    }

    static JSONObject call(String api, JSONObject body, int timeout) {
        try {
            JSONObject server = L.cfg.optJSONObject("server");
            final android.content.Context app = ctx();
            if (server == null || server.optString("url").isEmpty() || app == null) {
                dbg("call " + api + " skipped: server=" + (server != null) + " app=" + (app != null));
                return null;
            }
            String nonce = L.hex(L.sha256((System.nanoTime() + "|" + Math.random()).getBytes())).substring(0, 32);
            body.put("buildId", L.cfg.optString("buildId")).put("nonce", nonce).put("ts", System.currentTimeMillis()).put("device", device())
                    .put("platform", "android").put("arch", Build.SUPPORTED_ABIS[0]).put("appVersion", app.getPackageManager().getPackageInfo(app.getPackageName(), 0).versionName)
                    .put("measure", new JSONObject().put("cert", L.certHex).put("pkg", app.getPackageName()).put("installer", installer())).put("channel", L.channel);
            HttpURLConnection c = (HttpURLConnection) new URL(server.getString("url").replaceAll("/$", "") + api).openConnection();
            if (c instanceof javax.net.ssl.HttpsURLConnection) {
                javax.net.ssl.SSLSocketFactory f = tls(server);
                if (f != null) ((javax.net.ssl.HttpsURLConnection) c).setSSLSocketFactory(f);
            }
            c.setConnectTimeout(timeout);
            c.setReadTimeout(timeout);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("content-type", "application/json");
            OutputStream o = c.getOutputStream();
            o.write(body.toString().getBytes("UTF-8"));
            o.close();
            InputStream in = c.getInputStream();
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
            in.close();
            JSONObject r = new JSONObject(new String(bo.toByteArray(), "UTF-8"));
            String raw = r.getString("raw");
            PublicKey pk = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(android.util.Base64.decode(server.getString("ecPub"), 0)));
            Signature v = Signature.getInstance("SHA256withECDSA");
            v.initVerify(pk);
            v.update(raw.getBytes("UTF-8"));
            if (!v.verify(android.util.Base64.decode(r.getString("sigEc"), 0))) return null;
            JSONObject data = new JSONObject(raw);
            return nonce.equals(data.optString("nonce")) ? data : null;
        } catch (Throwable e) {
            dbg("call " + api + " " + e);
            return null;
        }
    }

    static void flush(int timeout) {
        if (queue.isEmpty()) return;
        JSONArray arr = new JSONArray();
        synchronized (queue) {
            for (JSONObject e : queue) arr.put(e);
        }
        try {
            if (call("/api/v1/risk", new JSONObject().put("events", arr), timeout) != null) queue.clear();
        } catch (Exception ignored) {
        }
    }

    /**
     * 平台官方设备证明（Google Play Integrity 经典接口）：服务端一次性挑战 → requestIntegrityToken(nonce = 挑战) → 服务端用 Play 管理中心的
     * 解密 / 验证密钥本地解出并校验（应用识别、签名证书、设备完整性、挑战、时间）。失败由服务端计 D23 风险，处置为提示 / 阻断 / 退出时本地同时执行。
     * 用反射调用：只有应用自己集成了 Play Integrity 库（com.google.android.play:integrity）才可用；没有该库、没有 Google Play 服务
     * （国内大多数设备）、调用失败都如实上报「不可用」（不计风险）。
     */
    static void attest() {
        if (!L.cfg.optBoolean("attest") || app == null) return;
        try {
            JSONObject c = call("/api/v1/challenge", new JSONObject(), 8000);
            if (c == null || c.optString("challenge").isEmpty()) return;
            String ch = c.getString("challenge");
            String token = null;
            String why = null;
            try {
                Class<?> f = Class.forName("com.google.android.play.core.integrity.IntegrityManagerFactory");
                Object mgr = f.getMethod("create", Context.class).invoke(null, app);
                Class<?> rq = Class.forName("com.google.android.play.core.integrity.IntegrityTokenRequest");
                Object bd = rq.getMethod("builder").invoke(null);
                bd = bd.getClass().getMethod("setNonce", String.class).invoke(bd, ch);
                Object req = bd.getClass().getMethod("build").invoke(bd);
                Object task = mgr.getClass().getMethod("requestIntegrityToken", rq).invoke(mgr, req);
                Object resp;
                try {
                    Class<?> tc = Class.forName("com.google.android.gms.tasks.Task");
                    resp = Class.forName("com.google.android.gms.tasks.Tasks").getMethod("await", tc, long.class, java.util.concurrent.TimeUnit.class).invoke(null, task, 30L, java.util.concurrent.TimeUnit.SECONDS);
                } catch (ClassNotFoundException e) {
                    // 旧版 Play Integrity 用 Play Core 自己的 Task
                    Class<?> tc = Class.forName("com.google.android.play.core.tasks.Task");
                    resp = Class.forName("com.google.android.play.core.tasks.Tasks").getMethod("await", tc).invoke(null, task);
                }
                token = (String) resp.getClass().getMethod("token").invoke(resp);
            } catch (ClassNotFoundException e) {
                why = "no-integrity-lib";
            } catch (java.lang.reflect.InvocationTargetException e) {
                Throwable t = e.getCause();
                why = "error:" + (t == null ? "?" : t.getClass().getSimpleName() + ":" + String.valueOf(t.getMessage()));
            } catch (Throwable e) {
                why = "error:" + e.getClass().getSimpleName();
            }
            JSONObject b = new JSONObject().put("app", app.getPackageName());
            if (token == null || token.isEmpty()) b.put("unavailable", why == null ? "no-token" : (why.length() > 180 ? why.substring(0, 180) : why));
            else b.put("challenge", ch).put("token", token);
            JSONObject v = call("/api/v1/platform-attest", b, 15000);
            dbg("attest " + (why != null ? "unavailable " + why : String.valueOf(v)));
            String a = action("attest");
            if (token != null && v != null && !v.optBoolean("ok") && ("warn".equals(a) || "block".equals(a) || "exit".equals(a))) hit("D23", "attest", "attest:" + v.optString("reason"));
        } catch (Throwable e) {
            dbg("attest " + e);
        }
    }

    // ── 应用完整性令牌：服务端核对安装包度量 / 吊销 / 风险等级 / 平台设备证明后签发；业务经 com.slbshield.Integrity 取请求头 ──
    static volatile String itToken;
    static volatile long itExp;
    static volatile byte[] itSk;
    static volatile long itLast;
    static final Object itLock = new Object();

    /** 取一张新令牌（阻塞，网络）：P-256 ECDH 收会话密钥 */
    static boolean itFetch() {
        synchronized (itLock) {
            if (itToken != null && System.currentTimeMillis() < itExp - (itExp - itLast) / 5) return true;
            try {
                java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
                g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
                java.security.KeyPair kp = g.generateKeyPair();
                JSONArray risks = new JSONArray();
                synchronized (fired) {
                    for (String f : fired) risks.put(f.split("\\|")[0]);
                }
                JSONObject r = call("/api/v1/token", new JSONObject().put("eph", android.util.Base64.encodeToString(kp.getPublic().getEncoded(), android.util.Base64.NO_WRAP)).put("risks", risks), 10000);
                if (r == null || !r.optBoolean("ok")) {
                    dbg("token " + (r == null ? "no-response" : r.optString("reason")));
                    return false;
                }
                String tok = r.getString("token");
                String jti = new JSONObject(new String(android.util.Base64.decode(tok.split("\\.")[1], android.util.Base64.URL_SAFE), "UTF-8")).getString("jti");
                PublicKey se = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(android.util.Base64.decode(r.getString("eph"), 0)));
                javax.crypto.KeyAgreement ka = javax.crypto.KeyAgreement.getInstance("ECDH");
                ka.init(kp.getPrivate());
                ka.doPhase(se, true);
                byte[] kk = L.hkdf(ka.generateSecret(), jti.getBytes("UTF-8"), "slb-token/wrap");
                byte[] sk = L.gcm(kk, android.util.Base64.decode(r.getString("sk"), 0), jti);
                itSk = sk;
                itToken = tok;
                itLast = System.currentTimeMillis();
                itExp = r.optLong("exp", itLast + 600000);
                dbg("token ok exp " + itExp);
                return true;
            } catch (Throwable e) {
                dbg("token " + e);
                return false;
            }
        }
    }

    /** 当前令牌：快过期（剩不到 1/5 有效期）时后台刷新；不阻塞 */
    static String itToken() {
        if (L.cfg == null || !L.cfg.optBoolean("token")) return null;
        long now = System.currentTimeMillis();
        if (itToken == null || now > itExp - (itExp - itLast) / 5) {
            new Thread(new Runnable() {
                public void run() {
                    itFetch();
                }
            }, "pool-3-thread-1").start();
        }
        return itToken != null && now < itExp ? itToken : null;
    }

    /** 给一个请求生成请求头 [名, 值, 名, 值]；没有可用令牌时不在主线程上最多等 5 秒；还没有则返回空数组 */
    static String[] itHeaders(String method, String url, byte[] body) {
        try {
            String tok = itToken();
            if (tok == null && Looper.myLooper() != Looper.getMainLooper()) {
                itFetch();
                tok = itToken != null && System.currentTimeMillis() < itExp ? itToken : null;
            }
            if (tok == null || itSk == null) return new String[0];
            URL u = new URL(url);
            String path = (u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath()) + (u.getQuery() != null ? "?" + u.getQuery() : "");
            long ts = System.currentTimeMillis();
            String base = ts + "\n" + method.toUpperCase(Locale.ROOT) + "\n" + path + "\n" + L.hex(L.sha256(body == null ? new byte[0] : body));
            javax.crypto.Mac m = javax.crypto.Mac.getInstance("HmacSHA256");
            m.init(new javax.crypto.spec.SecretKeySpec(itSk, "HmacSHA256"));
            String sig = android.util.Base64.encodeToString(m.doFinal(base.getBytes("UTF-8")), android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
            return new String[] {"X-SLB-Integrity", tok, "X-SLB-Integrity-Sig", ts + "." + sig};
        } catch (Throwable e) {
            dbg("token headers " + e);
            return new String[0];
        }
    }

    static void pullPolicy() {
        try {
            JSONObject r = call("/api/v1/policy", new JSONObject(), 8000);
            if (r == null) return;
            JSONObject p = r.optJSONObject("policy");
            if (p == null) return;
            if (p.optBoolean("revoked")) hit("D06", "integrity", "revoked");
            JSONObject d = p.optJSONObject("detections");
            if (d != null) overrides = d;
            JSONObject sg = p.optJSONObject("sigs");
            if (sg != null && sg.optInt("v") > 0 && sg.optInt("v") != sigs.optInt("v")) {
                sigs = sg;
                try {
                    java.io.FileOutputStream o = new java.io.FileOutputStream(new File(app.getFilesDir(), ".slbsig"));
                    o.write(sg.toString().getBytes("UTF-8"));
                    o.close();
                } catch (Throwable ignored) {
                }
                // 新特征立即复查一遍
                memoryToolCheck();
                autoClickerCheck();
                remoteControlCheck();
                injectionCheck();
                flush(5000);
            }
        } catch (Exception ignored) {
        }
    }
}
