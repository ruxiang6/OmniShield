import com.android.aapt.Resources.XmlNode;
import java.nio.file.*;
public class Dump { public static void main(String[] a) throws Exception { System.out.println(XmlNode.parseFrom(Files.readAllBytes(Paths.get(a[0])))); } }
