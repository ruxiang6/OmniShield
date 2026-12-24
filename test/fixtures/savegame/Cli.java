// 存档 SDK 测试用命令行（Java 版），参数与 cli.c 相同
import com.slbshield.save.SaveStore;
import java.io.File;
public class Cli {
    static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16); return b; }
    public static void main(String[] a) {
        SaveStore st = new SaveStore(new File(a[0]), unhex(a[1]), a[2]);
        if (!a[3].equals("-")) st.useMirror(new File(a[3]));
        String m = System.getenv("SLB_MIN");
        if (m != null) { final long mv = Long.parseLong(m); st.setCounterSource(new SaveStore.CounterSource() { public long min(String s) { return mv; } public void commit(String s, long c) { System.out.println("COMMIT " + s + " " + c); } }); }
        if (a[4].equals("write")) System.out.println("STATUS " + SaveStore.name(st.write(a[5], a.length > 6 ? unhex(a[6]) : new byte[0])));
        else {
            SaveStore.Result r = st.read(a[5]);
            StringBuilder h = new StringBuilder();
            if (r.data != null) for (byte x : r.data) h.append(String.format("%02x", x));
            System.out.println("STATUS " + r.statusName() + " " + h);
        }
    }
}
