package com.omnishield.deveco;

import com.google.gson.JsonObject;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.application.ApplicationStarter;
import com.intellij.openapi.options.ConfigurationException;
import org.jetbrains.annotations.NotNull;

import java.io.File;
import java.util.List;

/**
 * 自检（无界面）：devecostudio slbshield-selftest <鸿蒙工程目录>
 * 在真实的 DevEco 运行环境里：接入工程 → 构造设置页并读出默认值 → 改几项后「应用」→ 核对写入的 config.json / policy.json →
 * 重新打开设置页核对回读 → 关键函数为空时拒绝保存 → 移除。逐项打印 ✔ / ✖，退出码 = 失败项数。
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
        if (base == null || !Bundle.isHarmony(base)) {
            System.out.println("[selftest] 用法：devecostudio slbshield-selftest <鸿蒙工程目录>");
            System.exit(2);
        }
        check("插件自带构建插件与加固引擎", Bundle.dir() != null && Bundle.engine() != null, String.valueOf(Bundle.dir()));
        if (Bundle.connected(base)) Bundle.install(base, true);
        String[] r = Bundle.install(base, false);
        check("一键接入：slbshield/ 就位、hvigorfile.ts 加入插件", "1".equals(r[0]) && Bundle.connected(base) && read(new File(base, "hvigorfile.ts")).contains("slbShield()"), r[1].split("\n")[0]);
        try {
            ApplicationManager.getApplication().invokeAndWait(() -> {
                ShieldConfigurable c = new ShieldConfigurable(null, base);
                c.createComponent();
                check("设置页读出默认值（字符串加密开、原生全部混淆、调试器=退出、重签名=阻断）", c.strings.isSelected() && c.nativeMode.getSelectedIndex() == 0 && c.dets.get("debugger").getSelectedIndex() == 5 && c.dets.get("resign").getSelectedIndex() == 4 && !c.isModified(), "");
                c.nativeMode.setSelectedIndex(1);
                c.keyFuncs.setText("SignOrder, Crypto::Encrypt");
                c.cff.setSelected(false);
                c.dets.get("debugger").setSelectedIndex(2);
                c.protectWindows.setSelected(true);
                c.server.setText("https://risk.example.com");
                check("修改后标记为未保存", c.isModified(), "");
                try {
                    c.apply();
                } catch (ConfigurationException e) {
                    check("应用", false, e.getMessage());
                }
                JsonObject cfg = Bundle.read(new File(base, "slbshield/config.json"));
                JsonObject pol = Bundle.read(new File(base, "slbshield/policy.json"));
                JsonObject h = pol.getAsJsonObject("harmony");
                check("应用后写入 config.json：只混淆关键函数 + 函数列表", "key".equals(cfg.get("nativeObfuscation").getAsString()) && cfg.get("keyFunctions").toString().equals("[\"SignOrder\",\"Crypto::Encrypt\"]"), cfg.get("nativeObfuscation") + " " + cfg.get("keyFunctions"));
                check("应用后写入 policy.json：平坦化关、调试器=上报、窗口隐私模式开、风控服务器", h != null && !h.get("cff").getAsBoolean() && "report".equals(h.getAsJsonObject("detections").getAsJsonObject("debugger").get("action").getAsString())
                    && h.getAsJsonObject("detections").getAsJsonObject("screenCapture").get("protectWindows").getAsBoolean() && "https://risk.example.com".equals(pol.getAsJsonObject("server").get("url").getAsString()), "");
                check("保存后不再提示未保存", !c.isModified(), "");
                ShieldConfigurable c2 = new ShieldConfigurable(null, base);
                c2.createComponent();
                check("重新打开设置页，读回的值与保存的一致", c2.nativeMode.getSelectedIndex() == 1 && "SignOrder, Crypto::Encrypt".equals(c2.keyFuncs.getText()) && !c2.cff.isSelected() && c2.dets.get("debugger").getSelectedIndex() == 2 && c2.protectWindows.isSelected() && "https://risk.example.com".equals(c2.server.getText()), "");
                c2.keyFuncs.setText("");
                boolean refused = false;
                try {
                    c2.apply();
                } catch (ConfigurationException e) {
                    refused = e.getMessage().contains("关键函数");
                }
                check("「只混淆关键函数」但没填函数名时拒绝保存并提示", refused, "");
            });
        } catch (Throwable t) {
            check("设置页", false, t.toString());
        }
        String[] rm = Bundle.install(base, true);
        check("移除：hvigorfile.ts 还原、插件删除", "1".equals(rm[0]) && !Bundle.connected(base) && !read(new File(base, "hvigorfile.ts")).contains("slbShield"), rm[1].split("\n")[0]);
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
