// 模块签名校验测试（JVM）：java ModTest <状态目录> <包名> <用例目录>，cases.txt 每行：用例名 模块文件 清单文件
import com.slbshield.mod.ModuleVerifier;
import java.io.File;
import java.nio.file.Files;
public class ModTest {
  public static void main(String[] a) throws Exception {
    ModuleVerifier v = new ModuleVerifier(new File(a[0]), a[1]);
    File dir = new File(a[2]);
    for (String line : new String(Files.readAllBytes(new File(dir, "cases.txt").toPath()), "UTF-8").split("\n")) {
      String[] c = line.split(" ");
      if (c.length != 3) continue;
      int code = 0;
      try { v.loadVerified(new File(dir, c[1]), new String(Files.readAllBytes(new File(dir, c[2]).toPath()), "UTF-8")); }
      catch (ModuleVerifier.Rejected r) { code = r.getCode(); }
      System.out.println("CASE " + c[0] + " " + code);
    }
    System.out.println("ACCEPTED " + v.acceptedVersion("patch"));
  }
}
