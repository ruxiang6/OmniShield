import com.android.aapt.Resources.Item;
import com.android.aapt.Resources.Primitive;
import com.android.aapt.Resources.XmlAttribute;
import com.android.aapt.Resources.XmlElement;
import com.android.aapt.Resources.XmlNode;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * AAB 清单（aapt2 proto 格式）改写：
 *   用法：ManifestTool 输入.pb 输出.pb 壳Application 壳组件工厂 关闭备份(1/0) 追加权限(可空)
 *   输出一行 JSON：原 Application 与原组件工厂（写进壳配置，运行时委托）
 */
public class ManifestTool {
    static final String NS = "http://schemas.android.com/apk/res/android";
    static final int NAME = 0x01010003, DEBUGGABLE = 0x0101000f, TEST_ONLY = 0x01010272, ALLOW_BACKUP = 0x01010280, FACTORY = 0x0101057a;

    public static void main(String[] a) throws Exception {
        XmlNode root = XmlNode.parseFrom(Files.readAllBytes(Paths.get(a[0])));
        XmlElement.Builder manifest = root.getElement().toBuilder();
        String origApp = "", origFactory = "";
        for (int i = 0; i < manifest.getChildCount(); i++) {
            XmlNode c = manifest.getChild(i);
            if (!c.hasElement() || !"application".equals(c.getElement().getName())) continue;
            XmlElement.Builder app = c.getElement().toBuilder();
            origApp = get(app, NAME);
            origFactory = get(app, FACTORY);
            set(app, "name", NAME, a[2], null);
            set(app, "appComponentFactory", FACTORY, a[3], null);
            remove(app, DEBUGGABLE);
            remove(app, TEST_ONLY);
            if ("1".equals(a[4])) set(app, "allowBackup", ALLOW_BACKUP, "false", Item.newBuilder().setPrim(Primitive.newBuilder().setBooleanValue(false)).build());
            sort(app);
            manifest.setChild(i, c.toBuilder().setElement(app));
        }
        if (a.length > 5 && !a[5].isEmpty()) {
            boolean has = false;
            for (XmlNode c : manifest.getChildList())
                if (c.hasElement() && "uses-permission".equals(c.getElement().getName()) && a[5].equals(get(c.getElement().toBuilder(), NAME))) has = true;
            if (!has) {
                XmlElement.Builder p = XmlElement.newBuilder().setName("uses-permission");
                set(p, "name", NAME, a[5], null);
                manifest.addChild(0, XmlNode.newBuilder().setElement(p));
            }
        }
        Files.write(Paths.get(a[1]), root.toBuilder().setElement(manifest).build().toByteArray());
        System.out.println("{\"app\":\"" + origApp + "\",\"factory\":\"" + origFactory + "\"}");
    }

    static String get(XmlElement.Builder e, int id) {
        for (XmlAttribute x : e.getAttributeList()) if (x.getResourceId() == id) return x.getValue();
        return "";
    }

    static void remove(XmlElement.Builder e, int id) {
        for (int i = e.getAttributeCount() - 1; i >= 0; i--) if (e.getAttribute(i).getResourceId() == id) e.removeAttribute(i);
    }

    static void set(XmlElement.Builder e, String name, int id, String value, Item item) {
        remove(e, id);
        XmlAttribute.Builder b = XmlAttribute.newBuilder().setNamespaceUri(NS).setName(name).setValue(value).setResourceId(id);
        if (item != null) b.setCompiledItem(item);
        e.addAttribute(b);
    }

    /** 与 aapt2 一致：有资源 ID 的属性按 ID 升序在前，其余按名称排在后面 */
    static void sort(XmlElement.Builder e) {
        List<XmlAttribute> l = new ArrayList<XmlAttribute>(e.getAttributeList());
        l.sort(Comparator.comparingLong((XmlAttribute x) -> x.getResourceId() == 0 ? Long.MAX_VALUE : x.getResourceId()).thenComparing(XmlAttribute::getName));
        e.clearAttribute();
        e.addAllAttribute(l);
    }
}
