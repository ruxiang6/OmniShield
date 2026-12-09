import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * SLB-Shield SDK 字节码加固（JAR 内 class 文件）：
 *   字符串加密：LDC "明文" → LDC "密文" + INVOKESTATIC 解密类；非公开的 static final String 常量改在 <clinit> 里解密赋值
 *   日志删除：android.util.Log.v/d/i/w/e/wtf、Throwable.printStackTrace、System.out/err.print(ln) 调用去掉（参数出栈，返回值补 0）
 * 用法：java -cp asm.jar:. T 输入.jar 输出.jar 解密类内部名(如 a1b2/S) 密钥(十六进制) 跳过前缀(逗号分隔) 是否删日志(1/0)
 * 只改栈深不变的指令序列，不重算栈帧（COMPUTE_MAXS），不需要加载依赖类。
 */
public class T {
    static String dec;
    static char[] key;
    static String[] skip;
    static boolean logs;
    static int nStr, nLog, nCls, nIndy;

    static String enc(String s) {
        char[] c = s.toCharArray();
        for (int i = 0; i < c.length; i++) c[i] ^= key[(i * 7 + c.length) % key.length];
        return new String(c);
    }

    public static void main(String[] a) throws Exception {
        if ("--api".equals(a[0])) {
            api(a[1]);
            return;
        }
        if ("--scan".equals(a[0])) {
            scan(a);
            return;
        }
        if ("--bind".equals(a[0])) {
            bind(a[1], a[2], a[3], a[4].isEmpty() ? new String[0] : a[4].split(","));
            return;
        }
        dec = a[2];
        byte[] kb = new byte[a[3].length() / 2];
        for (int i = 0; i < kb.length; i++) kb[i] = (byte) Integer.parseInt(a[3].substring(i * 2, i * 2 + 2), 16);
        key = new char[kb.length / 2];
        for (int i = 0; i < key.length; i++) key[i] = (char) (((kb[i * 2] & 0xff) << 8) | (kb[i * 2 + 1] & 0xff));
        skip = a[4].isEmpty() ? new String[0] : a[4].split(",");
        logs = "1".equals(a[5]);
        if (a.length > 6 && !a[6].isEmpty()) loadConsts(a[6]);
        ZipFile in = new ZipFile(a[0]);
        ZipOutputStream out = new ZipOutputStream(new FileOutputStream(a[1]));
        Enumeration<? extends ZipEntry> en = in.entries();
        while (en.hasMoreElements()) {
            ZipEntry e = en.nextElement();
            if (e.isDirectory()) continue;
            byte[] b = read(in.getInputStream(e));
            String n = e.getName();
            if (n.endsWith(".class") && !n.startsWith("META-INF/") && !skipped(n)) {
                b = transform(b);
                nCls++;
            }
            out.putNextEntry(new ZipEntry(n));
            out.write(b);
            out.closeEntry();
        }
        in.close();
        out.close();
        System.out.println("{\"classes\":" + nCls + ",\"strings\":" + nStr + ",\"logs\":" + nLog + ",\"indyConcat\":" + nIndy + "}");
    }

    /**
     * SDK 防第三方调用（BK-037）：每个公开的非接口类在静态初始化开头调用授权检查（没有 <clinit> 的补一个）。
     * 宿主 App 不在授权名单里时，第一次用到 SDK 的类即抛出 SecurityException。不改任何方法签名，公开 API 不变
     */
    static void bind(String inJar, String outJar, final String checker, String[] skipPfx) throws Exception {
        skip = skipPfx;
        ZipFile in = new ZipFile(inJar);
        ZipOutputStream out = new ZipOutputStream(new FileOutputStream(outJar));
        int n = 0;
        for (Enumeration<? extends ZipEntry> en = in.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (e.isDirectory()) continue;
            byte[] b = read(in.getInputStream(e));
            String nm = e.getName();
            if (nm.endsWith(".class") && !nm.startsWith("META-INF/") && !skipped(nm) && !nm.equals(checker + ".class")) {
                ClassReader cr = new ClassReader(b);
                if ((cr.getAccess() & Opcodes.ACC_PUBLIC) != 0 && (cr.getAccess() & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) == 0) {
                    ClassWriter cw = new ClassWriter(cr, ClassWriter.COMPUTE_MAXS);
                    final boolean[] had = {false};
                    cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {
                        public MethodVisitor visitMethod(int acc, String name, String desc, String sig, String[] ex) {
                            MethodVisitor mv = super.visitMethod(acc, name, desc, sig, ex);
                            if (!"<clinit>".equals(name)) return mv;
                            had[0] = true;
                            return new MethodVisitor(Opcodes.ASM9, mv) {
                                public void visitCode() {
                                    super.visitCode();
                                    super.visitMethodInsn(Opcodes.INVOKESTATIC, checker, "c", "()V", false);
                                }
                            };
                        }

                        public void visitEnd() {
                            if (!had[0]) {
                                MethodVisitor mv = super.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                                mv.visitCode();
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC, checker, "c", "()V", false);
                                mv.visitInsn(Opcodes.RETURN);
                                mv.visitMaxs(0, 0);
                                mv.visitEnd();
                            }
                            super.visitEnd();
                        }
                    }, 0);
                    b = cw.toByteArray();
                    n++;
                }
            }
            out.putNextEntry(new ZipEntry(nm));
            out.write(b);
            out.closeEntry();
        }
        in.close();
        out.close();
        System.out.println("{\"bound\":" + n + "}");
    }

    /** 公开 API 清单（public / protected 的类、字段、方法签名），加固前后必须一致 */
    static void api(String jar) throws Exception {
        final java.util.TreeSet<String> out = new java.util.TreeSet<String>();
        ZipFile z = new ZipFile(jar);
        for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
            new ClassReader(read(z.getInputStream(e))).accept(new ClassVisitor(Opcodes.ASM9) {
                String cn;
                boolean pub;

                public void visit(int v, int acc, String name, String sig, String sup, String[] itf) {
                    cn = name;
                    pub = (acc & Opcodes.ACC_PUBLIC) != 0;
                    if (pub) out.add("C " + name + " " + (acc & ~Opcodes.ACC_SUPER & 0xffff) + " " + sup + " " + java.util.Arrays.toString(itf));
                }

                public FieldVisitor visitField(int acc, String name, String desc, String sig, Object value) {
                    if (pub && (acc & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0) out.add("F " + cn + "." + name + ":" + desc + " " + acc + (value != null ? " =" + value : ""));
                    return null;
                }

                public MethodVisitor visitMethod(int acc, String name, String desc, String sig, String[] ex) {
                    if (pub && (acc & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0 && (acc & Opcodes.ACC_SYNTHETIC) == 0) out.add("M " + cn + "." + name + desc + " " + (acc & ~Opcodes.ACC_VARARGS & 0xffff));
                    return null;
                }
            }, ClassReader.SKIP_CODE);
        }
        z.close();
        for (String x : out) System.out.println(x);
    }

    /** 继承链上有「SDK 和 android.jar 里都找不到」的父类 / 接口的类：方法可能重写依赖库的方法，名字不能改 */
    static void scan(String[] a) throws Exception {
        final java.util.Map<String, String[]> parents = new java.util.HashMap<String, String[]>();
        java.util.Set<String> known = new java.util.HashSet<String>();
        for (int i = 2; i < a.length; i++) {
            ZipFile z = new ZipFile(a[i]);
            for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
                String n = en.nextElement().getName();
                if (n.endsWith(".class")) known.add(n.substring(0, n.length() - 6));
            }
            z.close();
        }
        ZipFile z = new ZipFile(a[1]);
        for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
            new ClassReader(read(z.getInputStream(e))).accept(new ClassVisitor(Opcodes.ASM9) {
                public void visit(int v, int acc, String name, String sig, String sup, String[] itf) {
                    String[] p = new String[(itf == null ? 0 : itf.length) + 1];
                    p[0] = sup;
                    if (itf != null) System.arraycopy(itf, 0, p, 1, itf.length);
                    parents.put(name, p);
                }
            }, ClassReader.SKIP_CODE);
        }
        z.close();
        for (String c : parents.keySet()) if (unresolved(c, parents, known, new java.util.HashSet<String>())) System.out.println(c.replace('/', '.'));
    }

    static boolean unresolved(String c, java.util.Map<String, String[]> parents, java.util.Set<String> known, java.util.Set<String> seen) {
        if (c == null || !seen.add(c)) return false;
        String[] p = parents.get(c);
        if (p == null) return !known.contains(c);
        for (String x : p) if (x != null && unresolved(x, parents, known, seen)) return true;
        return false;
    }

    /** 原 jar 里公开 / 受保护的编译期常量（ConstantValue）：R8 可能去掉它们，这里补回，保证宿主 switch-case / 常量内联不受影响 */
    static final java.util.Map<String, Object> ORIG = new java.util.HashMap<String, Object>();

    static void loadConsts(String jar) throws Exception {
        ZipFile z = new ZipFile(jar);
        for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
            new ClassReader(read(z.getInputStream(e))).accept(new ClassVisitor(Opcodes.ASM9) {
                String cn;

                public void visit(int v, int acc, String name, String sig, String sup, String[] itf) {
                    cn = name;
                }

                public FieldVisitor visitField(int acc, String name, String desc, String sig, Object value) {
                    if (value != null && (acc & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0) ORIG.put(cn + "." + name + ":" + desc, value);
                    return null;
                }
            }, ClassReader.SKIP_CODE);
        }
        z.close();
    }

    static boolean skipped(String n) {
        for (String p : skip) if (!p.isEmpty() && n.startsWith(p)) return true;
        return false;
    }

    static byte[] read(InputStream in) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[65536];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        in.close();
        return o.toByteArray();
    }

    static byte[] transform(byte[] b) {
        ClassReader cr = new ClassReader(b);
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        final String[] owner = new String[1];
        final List<String[]> consts = new ArrayList<String[]>(); // {名称, 明文}
        final boolean[] isInterface = new boolean[1];
        final boolean[] hasClinit = new boolean[1];
        final List<Object[]> concats = new ArrayList<Object[]>();
        ClassVisitor cv = new ClassVisitor(Opcodes.ASM9, cw) {
            public void visit(int v, int acc, String name, String sig, String sup, String[] itf) {
                owner[0] = name;
                isInterface[0] = (acc & Opcodes.ACC_INTERFACE) != 0;
                super.visit(v, acc, name, sig, sup, itf);
            }

            public FieldVisitor visitField(int acc, String name, String desc, String sig, Object value) {
                if (value == null && (acc & Opcodes.ACC_FINAL) != 0) {
                    Object o = ORIG.get(owner[0] + "." + name + ":" + desc);
                    if (o != null) value = o;
                }
                // 非公开的 static final String 常量：去掉常量值，改在 <clinit> 里解密赋值（公开常量属于 API，调用方编译时会内联，保持原样）
                boolean pub = (acc & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0;
                if (!isInterface[0] && !pub && (acc & Opcodes.ACC_STATIC) != 0 && value instanceof String && ((String) value).length() > 0 && "Ljava/lang/String;".equals(desc)) {
                    consts.add(new String[]{name, (String) value});
                    return super.visitField(acc, name, desc, sig, null);
                }
                return super.visitField(acc, name, desc, sig, value);
            }

            public MethodVisitor visitMethod(int acc, String name, String desc, String sig, String[] ex) {
                MethodVisitor mv = new MethodVisitor(Opcodes.ASM9, super.visitMethod(acc, name, desc, sig, ex)) {
                    public void visitCode() {
                        super.visitCode();
                        if ("<clinit>".equals(name)) {
                            hasClinit[0] = true;
                            emitConsts(this.mv, owner[0], consts);
                        }
                    }

                    public void visitLdcInsn(Object v) {
                        if (v instanceof String && ((String) v).length() > 0) {
                            super.visitLdcInsn(enc((String) v));
                            super.visitMethodInsn(Opcodes.INVOKESTATIC, dec, "d", "(Ljava/lang/String;)Ljava/lang/String;", false);
                            nStr++;
                            return;
                        }
                        super.visitLdcInsn(v);
                    }

                    public void visitInvokeDynamicInsn(String n, String d, org.objectweb.asm.Handle bsm, Object... args) {
                        // Java 9+ 字符串拼接：模板里的常量片段是明文 → 换成生成的私有静态方法（StringBuilder 拼接，常量片段加密）
                        if ("java/lang/invoke/StringConcatFactory".equals(bsm.getOwner()) && "makeConcatWithConstants".equals(bsm.getName()) && args.length >= 1 && args[0] instanceof String) {
                            String m = "slb$c" + concats.size();
                            concats.add(new Object[]{m, d, args});
                            super.visitMethodInsn(Opcodes.INVOKESTATIC, owner[0], m, d, isInterface[0]);
                            nIndy++;
                            return;
                        }
                        super.visitInvokeDynamicInsn(n, d, bsm, args);
                    }

                    public void visitMethodInsn(int op, String o, String n, String d, boolean itf) {
                        if (logs && isLog(op, o, n, d)) {
                            Type[] args = Type.getArgumentTypes(d);
                            for (int i = args.length - 1; i >= 0; i--) super.visitInsn(args[i].getSize() == 2 ? Opcodes.POP2 : Opcodes.POP);
                            if (op != Opcodes.INVOKESTATIC) super.visitInsn(Opcodes.POP);
                            Type r = Type.getReturnType(d);
                            if (r.getSort() == Type.INT) super.visitInsn(Opcodes.ICONST_0);
                            nLog++;
                            return;
                        }
                        super.visitMethodInsn(op, o, n, d, itf);
                    }
                };
                return mv;
            }

            public void visitEnd() {
                for (Object[] c : concats) emitConcat(cv, owner[0], (String) c[0], (String) c[1], (Object[]) c[2]);
                // 常量要赋值但类里原来没有 <clinit>：补一个
                if (!consts.isEmpty() && !hasClinit[0]) {
                    MethodVisitor mv = super.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                    mv.visitCode();
                    emitConsts(mv, owner[0], consts);
                    mv.visitInsn(Opcodes.RETURN);
                    mv.visitMaxs(0, 0);
                    mv.visitEnd();
                }
                super.visitEnd();
            }
        };
        // ASM 先访问全部字段再访问方法，进入 <clinit> 时常量表已收集完
        cr.accept(cv, 0);
        return cw.toByteArray();
    }

    /** 生成拼接方法：参数与原 invokedynamic 相同，按模板依次 append（\u0001 = 参数，\u0002 = 常量） */
    static void emitConcat(ClassVisitor cv, String owner, String name, String desc, Object[] args) {
        MethodVisitor mv = cv.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC, name, desc, null, null);
        mv.visitCode();
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        String recipe = (String) args[0];
        Type[] ps = Type.getArgumentTypes(desc);
        int arg = 0, slot = 0, cst = 1;
        StringBuilder lit = new StringBuilder();
        for (int i = 0; i <= recipe.length(); i++) {
            char ch = i < recipe.length() ? recipe.charAt(i) : 1;
            if (i < recipe.length() && ch != 1 && ch != 2) {
                lit.append(ch);
                continue;
            }
            if (lit.length() > 0) {
                mv.visitLdcInsn(enc(lit.toString()));
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, dec, "d", "(Ljava/lang/String;)Ljava/lang/String;", false);
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
                nStr++;
                lit.setLength(0);
            }
            if (i == recipe.length()) break;
            if (ch == 1) {
                Type t = ps[arg++];
                mv.visitVarInsn(t.getOpcode(Opcodes.ILOAD), slot);
                slot += t.getSize();
                String ad;
                switch (t.getSort()) {
                    case Type.BOOLEAN: ad = "Z"; break;
                    case Type.CHAR: ad = "C"; break;
                    case Type.BYTE: case Type.SHORT: case Type.INT: ad = "I"; break;
                    case Type.LONG: ad = "J"; break;
                    case Type.FLOAT: ad = "F"; break;
                    case Type.DOUBLE: ad = "D"; break;
                    default: ad = "Ljava/lang/Object;";
                }
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(" + ad + ")Ljava/lang/StringBuilder;", false);
            } else {
                Object c = args[cst++];
                mv.visitLdcInsn(c instanceof String ? enc((String) c) : c);
                if (c instanceof String) mv.visitMethodInsn(Opcodes.INVOKESTATIC, dec, "d", "(Ljava/lang/String;)Ljava/lang/String;", false);
                String ad = c instanceof Integer ? "I" : c instanceof Long ? "J" : c instanceof Float ? "F" : c instanceof Double ? "D" : "Ljava/lang/Object;";
                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(" + ad + ")Ljava/lang/StringBuilder;", false);
            }
        }
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    static void emitConsts(MethodVisitor mv, String owner, List<String[]> consts) {
        for (String[] c : consts) {
            mv.visitLdcInsn(enc(c[1]));
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, dec, "d", "(Ljava/lang/String;)Ljava/lang/String;", false);
            mv.visitFieldInsn(Opcodes.PUTSTATIC, owner, c[0], "Ljava/lang/String;");
            nStr++;
        }
    }

    static boolean isLog(int op, String o, String n, String d) {
        if (op == Opcodes.INVOKESTATIC && "android/util/Log".equals(o) && d.endsWith(")I") && (n.equals("v") || n.equals("d") || n.equals("i") || n.equals("w") || n.equals("e") || n.equals("wtf"))) return true;
        if (op == Opcodes.INVOKEVIRTUAL && n.equals("printStackTrace") && d.equals("()V") && (o.equals("java/lang/Throwable") || o.equals("java/lang/Exception") || o.equals("java/lang/RuntimeException") || o.equals("java/lang/Error"))) return true;
        if (op == Opcodes.INVOKEVIRTUAL && "java/io/PrintStream".equals(o) && (n.equals("println") || n.equals("print")) && d.endsWith(")V")) return true;
        return false;
    }
}
