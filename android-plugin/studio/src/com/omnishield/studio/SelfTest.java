package com.omnishield.studio;

import com.google.gson.JsonObject;
import com.intellij.openapi.actionSystem.ActionGroup;
import com.intellij.openapi.actionSystem.ActionManager;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.DefaultActionGroup;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.application.ApplicationStarter;
import com.intellij.openapi.options.ConfigurationException;
import org.jetbrains.annotations.NotNull;

import java.io.File;
import java.util.List;

/**
 * 自检（无界面）：studio slbshield-selftest <安卓工程根目录>
 * 在真实的 Android Studio 运行环境里：菜单已注册 → 接入工程 → 设置页读出默认值 → 修改后「应用」→ 核对写入的 config.json / policy.json →
 * 重新打开设置页核对回读 → 构建类型为空时拒绝保存 → 移除。逐项打印 ✔ / ✖，退出码 = 失败项数。
 */
public class SelfTest implements ApplicationStarter {
    private int fail = 0;

    @Override
    public boolean isHeadless() { return true; }

    private void check(String name, boolean ok, String detail) {
        if (!ok) fail++;
        System.out.println((ok ? "[selftest] ✔ " : "[selftest] ✖ ") + name + (detail.isEmpty() ? "" : "  — " + detail));
    }

    @Override
    public void main(@NotNull List<String> raw) {
        String base = raw.size() > 1 ? raw.get(1) : null;
        if (base == null || !Bundle.isAndroid(base)) {
            System.out.println("[selftest] 用法：studio slbshield-selftest <安卓工程根目录>");
            System.exit(2);
        }
        AnAction g = ActionManager.getInstance().getAction("SlbShield.Group");
        AnAction main = ActionManager.getInstance().getAction("MainMenu");
        boolean inMain = false;
        if (main instanceof DefaultActionGroup mg) for (AnAction x : mg.getChildActionsOrStubs()) if ("SlbShield.Group".equals(ActionManager.getInstance().getId(x))) inMain = true;
        check("顶部菜单「SLB-Shield」已注册（接入 / 设置 / 报告 / 移除 / 使用引导）", g instanceof ActionGroup && inMain && ActionManager.getInstance().getAction("SlbShield.Connect") != null, "");
        check("插件自带构建插件与加固引擎", Bundle.dir() != null && Bundle.engine() != null, String.valueOf(Bundle.dir()));
        check("找到本机 Node.js", Bundle.node() != null, String.valueOf(Bundle.node()));
        if (Bundle.connected(base)) Bundle.installWithProgress(null, base, true);
        String[] r = Bundle.installWithProgress(null, base, false);
        check("一键接入：slbshield/ 就位、app/build.gradle 加了 apply from", "1".equals(r[0]) && Bundle.connected(base) && read(new File(base, "app/build.gradle")).contains("slbshield.gradle"), r[1].split("\n")[0]);
        try {
            ApplicationManager.getApplication().invokeAndWait(() -> {
                ShieldConfigurable c = new ShieldConfigurable(null, base);
                c.createComponent();
                check("设置页读出默认值（字符串加密开、函数抽取开、调试器=退出、Root=上报、防截屏关）", c.stringEncrypt.isSelected() && c.extract.isSelected() && c.dets.get("debugger").getSelectedIndex() == 5
                    && c.dets.get("root").getSelectedIndex() == 2 && !c.protectWindows.isSelected() && "release".equals(c.buildTypes.getText()) && !c.isModified(), "");
                check("设置页：NDK 编译期混淆默认关闭、关键函数输入框不可用", c.nativeObf.getSelectedIndex() == 0 && !c.keyFuncs.isEnabled(), "");
                c.nativeObf.setSelectedIndex(1);
                check("选「全部函数」时提示性能影响", c.obfNote.getText().contains("变慢"), c.obfNote.getText());
                c.nativeObf.setSelectedIndex(2);
                boolean needKeys = false;
                try {
                    c.apply();
                } catch (ConfigurationException e) {
                    needKeys = e.getMessage().contains("关键函数");
                }
                check("选「只混淆关键函数」却没填函数名时拒绝保存", needKeys && c.keyFuncs.isEnabled(), "");
                c.keyFuncs.setText("SignOrder, Crypto::*");
                c.vmp.setText("com.example.gradledemo.MainActivity#sign, com.bank.*");
                c.cff.setSelected(true);
                c.dets.get("root").setSelectedIndex(4);
                c.protectWindows.setSelected(true);
                c.buildTypes.setText("release, staging");
                c.server.setText("https://risk.example.com");
                check("修改后标记为未保存", c.isModified(), "");
                try {
                    c.apply();
                } catch (ConfigurationException e) {
                    check("应用", false, e.getMessage());
                }
                JsonObject cfg = Bundle.read(new File(base, "slbshield/config.json"));
                JsonObject pol = Bundle.read(new File(base, "slbshield/policy.json"));
                JsonObject a = pol.getAsJsonObject("android");
                check("应用后写入 config.json：构建类型 release + staging", "[\"release\",\"staging\"]".equals(String.valueOf(cfg.get("buildTypes"))), String.valueOf(cfg.get("buildTypes")));
                check("应用后写入 config.json：nativeObfuscation=key、keyFunctions", "\"key\"".equals(String.valueOf(cfg.get("nativeObfuscation"))) && "[\"SignOrder\",\"Crypto::*\"]".equals(String.valueOf(cfg.get("keyFunctions"))), cfg.get("nativeObfuscation") + " " + cfg.get("keyFunctions"));
                check("应用后写入 policy.json：VMP 方法、平坦化开、Root=阻断、防截屏开、风控服务器", a != null && a.getAsJsonObject("vmp").get("include").toString().equals("[\"com.example.gradledemo.MainActivity#sign\",\"com.bank.*\"]")
                    && a.getAsJsonObject("cff").get("enabled").getAsBoolean() && "block".equals(a.getAsJsonObject("detections").getAsJsonObject("root").get("action").getAsString())
                    && a.getAsJsonObject("detections").getAsJsonObject("screenCapture").get("protectWindows").getAsBoolean() && "https://risk.example.com".equals(pol.getAsJsonObject("server").get("url").getAsString()), "");
                check("保存后不再提示未保存", !c.isModified(), "");
                ShieldConfigurable c2 = new ShieldConfigurable(null, base);
                c2.createComponent();
                check("重新打开设置页，读回的值与保存的一致", c2.vmp.getText().equals("com.example.gradledemo.MainActivity#sign, com.bank.*") && c2.cff.isSelected() && c2.dets.get("root").getSelectedIndex() == 4
                    && c2.protectWindows.isSelected() && "release, staging".equals(c2.buildTypes.getText()) && "https://risk.example.com".equals(c2.server.getText())
                    && c2.nativeObf.getSelectedIndex() == 2 && "SignOrder, Crypto::*".equals(c2.keyFuncs.getText()), "");
                c2.buildTypes.setText(" ");
                boolean refused = false;
                try {
                    c2.apply();
                } catch (ConfigurationException e) {
                    refused = e.getMessage().contains("构建类型");
                }
                check("构建类型为空时拒绝保存并提示", refused, "");
            });
        } catch (Throwable t) {
            check("设置页", false, t.toString());
        }
        String keep = System.getenv("SLBSHIELD_SELFTEST_KEEP");
        if (keep == null) {
            String[] rm = Bundle.installWithProgress(null, base, true);
            check("移除：build.gradle 还原、引擎删除、配置保留", "1".equals(rm[0]) && !Bundle.connected(base) && !read(new File(base, "app/build.gradle")).contains("slbshield") && new File(base, "slbshield/policy.json").isFile(), rm[1].split("\n")[0]);
        }
        System.out.println("[selftest] 失败 " + fail + " 项");
        System.exit(fail);
    }

    private static String read(File f) {
        try {
            return java.nio.file.Files.readString(f.toPath());
        } catch (Exception e) {
            return "";
        }
    }
}
