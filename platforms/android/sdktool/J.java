import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.io.*;
import java.util.*;
import java.util.zip.*;

/**
 * SLB-Shield SDK 代码虚拟化 / Java2C（BK-035）：JVM 栈式字节码 → 寄存器式 smali 文本（交给 vmp.mjs 的同一套编码器），以及把方法体换成调用桩。
 *   J --dump 输入.jar 匹配(类全名#方法，逗号分隔，* 通配) → 每行一个 JSON：{cls,name,desc,static,smali} 或 {cls,name,desc,skip}
 *   J --stub 输入.jar 输出.jar V类内部名 清单文件(每行：类内部名 方法名 描述符 编号)
 * 寄存器布局：[操作数栈 maxStack 个][非参数局部变量][参数 pN]；宽值占两个寄存器，值在第一个
 */
public class J {
    static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }

    static String jstr(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"";
    }

    static boolean match(List<String> pats, String cls, String name) {
        String full = cls.replace('/', '.') + "#" + name;
        for (String p : pats) {
            if (p.startsWith("=")) {
                if (p.substring(1).equals(full)) return true;
                continue;
            }
            String[] cm = p.split("#", 2);
            String re = cm[0].replace(".", "\\.").replace("$", "\\$").replace("*", ".*") + "#" + (cm.length > 1 ? cm[1].replace("*", ".*") : ".*");
            if (full.matches(re)) return true;
        }
        return false;
    }

    public static void main(String[] a) throws Exception {
        if ("--dump".equals(a[0])) dump(a[1], Arrays.asList(a[2].split(",")));
        else if ("--list".equals(a[0])) list(a[1]);
        else if ("--stub".equals(a[0])) stub(a[1], a[2], a[3], a[4]);
    }

    static byte[] read(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] b = new byte[16384];
        int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n);
        return o.toByteArray();
    }

    static void list(String jar) throws Exception {
        ZipFile z = new ZipFile(jar);
        PrintStream out = new PrintStream(System.out, true, "UTF-8");
        for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
            ClassNode cn = new ClassNode();
            new ClassReader(read(z.getInputStream(e))).accept(cn, ClassReader.SKIP_CODE);
            for (MethodNode m : cn.methods) out.println(cn.name + " " + m.name + " " + m.desc);
        }
        z.close();
    }

    static void dump(String jar, List<String> pats) throws Exception {
        ZipFile z = new ZipFile(jar);
        PrintStream out = new PrintStream(System.out, true, "UTF-8");
        for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (!e.getName().endsWith(".class") || e.getName().startsWith("META-INF/")) continue;
            ClassNode cn = new ClassNode();
            new ClassReader(read(z.getInputStream(e))).accept(cn, 0);
            if ((cn.access & Opcodes.ACC_INTERFACE) != 0) continue;
            for (MethodNode m : cn.methods) {
                if (!match(pats, cn.name, m.name)) continue;
                String head = "{\"cls\":" + jstr(cn.name) + ",\"name\":" + jstr(m.name) + ",\"desc\":" + jstr(m.desc) + ",\"static\":" + ((m.access & Opcodes.ACC_STATIC) != 0);
                String why = null;
                String sm = null;
                try {
                    sm = translate(cn, m);
                } catch (Exception ex) {
                    why = ex.getMessage();
                }
                if (why != null) out.println(head + ",\"skip\":" + jstr(why) + "}");
                else out.println(head + ",\"smali\":" + jstr(sm) + "}");
            }
        }
        z.close();
    }

    static String tdesc(Type t) {
        return t.getDescriptor();
    }

    static String translate(ClassNode cn, MethodNode m) throws Exception {
        // synchronized 方法：桩保留 synchronized 修饰，锁在桩上（d8 会给桩生成 monitor 指令），方法体照常虚拟化
        if ((m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_BRIDGE)) != 0) throw new Exception("modifier");
        if (m.name.startsWith("<")) throw new Exception("ctor");
        Frame<BasicValue>[] fr = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(cn.name, m);
        boolean st = (m.access & Opcodes.ACC_STATIC) != 0;
        int insSlots = (st ? 0 : 1);
        for (Type t : Type.getArgumentTypes(m.desc)) insSlots += t.getSize();
        int maxStack = m.maxStack, extra = Math.max(0, m.maxLocals - insSlots);
        int locals = maxStack + extra + 2; // 最后两个是临时寄存器（boolean[] / byte[] 运行期区分、多维数组维度表）
        if (locals + insSlots > 200) throw new Exception("regs");
        // 局部变量槽 → 寄存器名
        final int ISL = insSlots, MS = maxStack;
        java.util.function.IntFunction<String> loc = (j) -> j < ISL ? "p" + j : "v" + (MS + j - ISL);
        StringBuilder sb = new StringBuilder();
        sb.append("    .locals ").append(locals).append('\n');
        Map<LabelNode, String> labels = new HashMap<>();
        int[] lc = {0};
        java.util.function.Function<LabelNode, String> lab = (l) -> labels.computeIfAbsent(l, k -> ":L" + (lc[0]++));
        List<String> payloads = new ArrayList<>();
        AbstractInsnNode[] ins = m.instructions.toArray();
        // 异常处理入口：入口处的操作数栈只有异常对象（v0），用 move-exception 取出
        Set<LabelNode> handlers = new HashSet<>();
        if (m.tryCatchBlocks != null) for (TryCatchBlockNode t : m.tryCatchBlocks) handlers.add(t.handler);
        for (int idx = 0; idx < ins.length; idx++) {
            AbstractInsnNode in = ins[idx];
            Frame<BasicValue> f = fr[idx];
            if (in instanceof LabelNode) {
                sb.append("    ").append(lab.apply((LabelNode) in)).append('\n');
                if (handlers.contains(in)) sb.append("    move-exception v0\n");
                continue;
            }
            if (in instanceof LineNumberNode || in instanceof FrameNode) continue;
            if (f == null) continue; // 不可达
            int op = in.getOpcode();
            int sz = f.getStackSize();
            // 栈中第 i 个值的寄存器（按宽度累加）
            int[] off = new int[sz + 1];
            for (int i = 0; i < sz; i++) off[i + 1] = off[i] + f.getStack(i).getSize();
            java.util.function.IntFunction<String> S = (i) -> "v" + off[i]; // 第 i 个栈值
            java.util.function.IntFunction<BasicValue> V = (i) -> f.getStack(i);
            String top = sz > 0 ? S.apply(sz - 1) : null;
            String nextPush = "v" + off[sz]; // 新压栈值的位置
            String scratch = "v" + (maxStack + extra);
            String line;
            if (op == Opcodes.BALOAD || op == Opcodes.BASTORE) {
                // JVM 的 baload / bastore 同时用于 boolean[] 与 byte[]：运行期按数组类型分派
                String arr = op == Opcodes.BALOAD ? S.apply(sz - 2) : S.apply(sz - 3);
                String lb = ":Z" + idx, le = ":E" + idx;
                String zb = op == Opcodes.BALOAD ? "aget-boolean " + S.apply(sz - 2) + ", " + S.apply(sz - 2) + ", " + S.apply(sz - 1) : "aput-boolean " + S.apply(sz - 1) + ", " + S.apply(sz - 3) + ", " + S.apply(sz - 2);
                line = "instance-of " + scratch + ", " + arr + ", [Z\n    if-nez " + scratch + ", " + lb + "\n    " + emit(in, op, f, sz, off, S, V, top, nextPush, loc, lab, payloads, m, cn) + "\n    goto/32 " + le + "\n    " + lb + "\n    " + zb + "\n    " + le;
            } else line = emit(in, op, f, sz, off, S, V, top, nextPush, loc, lab, payloads, m, cn);
            sb.append("    ").append(line).append('\n');
        }
        if (m.tryCatchBlocks != null)
            for (TryCatchBlockNode t : m.tryCatchBlocks) {
                String range = "{" + lab.apply(t.start) + " .. " + lab.apply(t.end) + "} " + lab.apply(t.handler);
                sb.append("    ").append(t.type == null ? ".catchall " + range : ".catch L" + t.type + "; " + range).append('\n');
            }
        for (String p : payloads) sb.append(p);
        return sb.toString();
    }

    static int argSlots(MethodNode m) {
        int n = (m.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        for (Type t : Type.getArgumentTypes(m.desc)) n += t.getSize();
        return n;
    }

    /** dup_x 系列：栈顶 g 个值复制一份插到其下 m 个值之下。[M][G] → [G][M][G] */
    static String dupX(java.util.function.IntFunction<BasicValue> V, int[] off, int sz, int g, int m) {
        int b = sz - g - m;
        int sG = off[sz] - off[sz - g], sM = off[sz - g] - off[b];
        List<String> L = new ArrayList<>();
        // 1. G 复制到最高处
        for (int i = sz - g; i < sz; i++) L.add(mv(V.apply(i)) + " v" + (off[i] + sG) + ", v" + off[i]);
        // 2. M 自上而下整体上移 sG
        for (int i = sz - g - 1; i >= b; i--) L.add(mv(V.apply(i)) + " v" + (off[i] + sG) + ", v" + off[i]);
        // 3. 最高处的 G 复制到底部
        for (int i = sz - g; i < sz; i++) L.add(mv(V.apply(i)) + " v" + (off[i] - off[sz - g] + off[b]) + ", v" + (off[i] + sG));
        return String.join("\n    ", L);
    }

    static String mv(BasicValue v) {
        return v.getSize() == 2 ? "move-wide/16" : v == BasicValue.REFERENCE_VALUE || (v.getType() != null && v.getType().getSort() >= Type.ARRAY) ? "move-object/16" : "move/16";
    }

    static boolean isRef(BasicValue v) {
        return v.getType() != null && (v.getType().getSort() == Type.OBJECT || v.getType().getSort() == Type.ARRAY);
    }

    static String suffix(String d) {
        switch (d.charAt(0)) {
            case 'Z': return "-boolean";
            case 'B': return "-byte";
            case 'C': return "-char";
            case 'S': return "-short";
            case 'J': case 'D': return "-wide";
            case 'L': case '[': return "-object";
            default: return "";
        }
    }

    static String emit(AbstractInsnNode in, int op, Frame<BasicValue> f, int sz, int[] off, java.util.function.IntFunction<String> S, java.util.function.IntFunction<BasicValue> V, String top, String push,
                       java.util.function.IntFunction<String> loc, java.util.function.Function<LabelNode, String> lab, List<String> payloads, MethodNode m, ClassNode cn) throws Exception {
        String T1 = sz >= 1 ? S.apply(sz - 1) : null, T2 = sz >= 2 ? S.apply(sz - 2) : null, T3 = sz >= 3 ? S.apply(sz - 3) : null;
        switch (op) {
            case Opcodes.NOP: return "nop";
            case Opcodes.ACONST_NULL: return "const/4 " + push + ", 0x0";
            case Opcodes.ICONST_M1: case Opcodes.ICONST_0: case Opcodes.ICONST_1: case Opcodes.ICONST_2: case Opcodes.ICONST_3: case Opcodes.ICONST_4: case Opcodes.ICONST_5:
                return "const " + push + ", " + (op - Opcodes.ICONST_0);
            case Opcodes.LCONST_0: case Opcodes.LCONST_1: return "const-wide " + push + ", " + (op - Opcodes.LCONST_0) + "L";
            case Opcodes.FCONST_0: case Opcodes.FCONST_1: case Opcodes.FCONST_2: return "const " + push + ", 0x" + Integer.toHexString(Float.floatToRawIntBits(op - Opcodes.FCONST_0));
            case Opcodes.DCONST_0: case Opcodes.DCONST_1: return "const-wide " + push + ", 0x" + Long.toHexString(Double.doubleToRawLongBits(op - Opcodes.DCONST_0)) + "L";
            case Opcodes.BIPUSH: case Opcodes.SIPUSH: return "const " + push + ", " + ((IntInsnNode) in).operand;
            case Opcodes.LDC: {
                Object c = ((LdcInsnNode) in).cst;
                if (c instanceof Integer) return "const " + push + ", " + c;
                if (c instanceof Float) return "const " + push + ", 0x" + Integer.toHexString(Float.floatToRawIntBits((Float) c));
                if (c instanceof Long) return "const-wide " + push + ", 0x" + Long.toHexString((Long) c) + "L";
                if (c instanceof Double) return "const-wide " + push + ", 0x" + Long.toHexString(Double.doubleToRawLongBits((Double) c)) + "L";
                if (c instanceof String) return "const-string " + push + ", \"" + esc((String) c) + "\"";
                if (c instanceof Type) return "const-class " + push + ", " + ((Type) c).getDescriptor();
                throw new Exception("ldc");
            }
            case Opcodes.ILOAD: case Opcodes.FLOAD: return "move/16 " + push + ", " + loc.apply(((VarInsnNode) in).var);
            case Opcodes.LLOAD: case Opcodes.DLOAD: return "move-wide/16 " + push + ", " + loc.apply(((VarInsnNode) in).var);
            case Opcodes.ALOAD: return "move-object/16 " + push + ", " + loc.apply(((VarInsnNode) in).var);
            case Opcodes.ISTORE: case Opcodes.FSTORE: return "move/16 " + loc.apply(((VarInsnNode) in).var) + ", " + T1;
            case Opcodes.LSTORE: case Opcodes.DSTORE: return "move-wide/16 " + loc.apply(((VarInsnNode) in).var) + ", " + T1;
            case Opcodes.ASTORE: return "move-object/16 " + loc.apply(((VarInsnNode) in).var) + ", " + T1;
            case Opcodes.IINC: {
                IincInsnNode n = (IincInsnNode) in;
                String r = loc.apply(n.var);
                return "add-int/lit16 " + r + ", " + r + ", " + n.incr;
            }
            case Opcodes.IALOAD: return "aget " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.FALOAD: return "aget " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.LALOAD: case Opcodes.DALOAD: return "aget-wide " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.AALOAD: return "aget-object " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.BALOAD: return "aget-byte " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.CALOAD: return "aget-char " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.SALOAD: return "aget-short " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.IASTORE: case Opcodes.FASTORE: return "aput " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.LASTORE: case Opcodes.DASTORE: return "aput-wide " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.AASTORE: return "aput-object " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.BASTORE: return "aput-byte " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.CASTORE: return "aput-char " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.SASTORE: return "aput-short " + T1 + ", " + T3 + ", " + T2;
            case Opcodes.POP: case Opcodes.POP2: return "nop";
            case Opcodes.DUP: return mv(V.apply(sz - 1)) + " " + push + ", " + T1;
            case Opcodes.DUP_X1: return dupX(V, off, sz, 1, 1);
            case Opcodes.DUP_X2: return dupX(V, off, sz, 1, V.apply(sz - 2).getSize() == 2 ? 1 : 2);
            case Opcodes.DUP2_X1: return dupX(V, off, sz, V.apply(sz - 1).getSize() == 2 ? 1 : 2, 1);
            case Opcodes.DUP2_X2: {
                int g = V.apply(sz - 1).getSize() == 2 ? 1 : 2;
                return dupX(V, off, sz, g, V.apply(sz - 1 - g).getSize() == 2 ? 1 : 2);
            }
            case Opcodes.MULTIANEWARRAY: {
                MultiANewArrayInsnNode n = (MultiANewArrayInsnNode) in;
                int locals = m.maxStack + Math.max(0, m.maxLocals - argSlots(m)) ;
                String s1 = "v" + locals, s2 = "v" + (locals + 1);
                StringBuilder b = new StringBuilder("const " + s1 + ", " + n.dims + "\n    new-array " + s1 + ", " + s1 + ", [I");
                for (int i = 0; i < n.dims; i++) b.append("\n    const ").append(s2).append(", ").append(i).append("\n    aput ").append(S.apply(sz - n.dims + i)).append(", ").append(s1).append(", ").append(s2);
                String comp = n.desc.substring(n.dims);
                String[][] prim = {{"I", "Integer"}, {"J", "Long"}, {"Z", "Boolean"}, {"B", "Byte"}, {"C", "Character"}, {"S", "Short"}, {"F", "Float"}, {"D", "Double"}};
                String cc = null;
                for (String[] p : prim) if (p[0].equals(comp)) cc = "sget-object " + s2 + ", Ljava/lang/" + p[1] + ";->TYPE:Ljava/lang/Class;";
                if (cc == null) cc = "const-class " + s2 + ", " + comp;
                String dst = S.apply(sz - n.dims);
                b.append("\n    ").append(cc).append("\n    invoke-static {").append(s2).append(", ").append(s1).append("}, Ljava/lang/reflect/Array;->newInstance(Ljava/lang/Class;[I)Ljava/lang/Object;\n    move-result-object ").append(dst).append("\n    check-cast ").append(dst).append(", ").append(n.desc);
                return b.toString();
            }
            case Opcodes.DUP2: {
                if (V.apply(sz - 1).getSize() == 2) return "move-wide/16 " + push + ", " + T1;
                return mv(V.apply(sz - 2)) + " " + push + ", " + T2 + "\n    " + mv(V.apply(sz - 1)) + " v" + (off[sz] + 1) + ", " + T1;
            }
            case Opcodes.SWAP: {
                // 临时值放专用寄存器：栈满时「栈顶之上」就是第一个局部变量，不能借用
                String a = T2, b = T1;
                String tmp = "v" + (m.maxStack + Math.max(0, m.maxLocals - argSlots(m)));
                push = tmp;
                return mv(V.apply(sz - 1)) + " " + push + ", " + b + "\n    " + mv(V.apply(sz - 2)) + " " + b + ", " + a + "\n    " + mv(V.apply(sz - 1)) + " " + a + ", " + push;
            }
            case Opcodes.IADD: case Opcodes.ISUB: case Opcodes.IMUL: case Opcodes.IDIV: case Opcodes.IREM: case Opcodes.IAND: case Opcodes.IOR: case Opcodes.IXOR: case Opcodes.ISHL: case Opcodes.ISHR: case Opcodes.IUSHR:
            case Opcodes.LADD: case Opcodes.LSUB: case Opcodes.LMUL: case Opcodes.LDIV: case Opcodes.LREM: case Opcodes.LAND: case Opcodes.LOR: case Opcodes.LXOR: case Opcodes.LSHL: case Opcodes.LSHR: case Opcodes.LUSHR:
            case Opcodes.FADD: case Opcodes.FSUB: case Opcodes.FMUL: case Opcodes.FDIV: case Opcodes.DADD: case Opcodes.DSUB: case Opcodes.DMUL: case Opcodes.DDIV: {
                String[] names = {"add", "sub", "mul", "div", "rem"};
                String name, ty;
                if (op >= Opcodes.IADD && op <= Opcodes.DREM) { name = names[(op - Opcodes.IADD) / 4]; ty = new String[]{"int", "long", "float", "double"}[(op - Opcodes.IADD) % 4]; }
                else if (op >= Opcodes.ISHL && op <= Opcodes.LUSHR) { name = new String[]{"shl", "shr", "ushr"}[(op - Opcodes.ISHL) / 2]; ty = (op - Opcodes.ISHL) % 2 == 0 ? "int" : "long"; }
                else { name = new String[]{"and", "or", "xor"}[(op - Opcodes.IAND) / 2]; ty = (op - Opcodes.IAND) % 2 == 0 ? "int" : "long"; }
                return name + "-" + ty + " " + T2 + ", " + T2 + ", " + T1;
            }
            case Opcodes.INEG: return "neg-int " + T1 + ", " + T1;
            case Opcodes.LNEG: return "neg-long " + T1 + ", " + T1;
            case Opcodes.FNEG: return "neg-float " + T1 + ", " + T1;
            case Opcodes.DNEG: return "neg-double " + T1 + ", " + T1;
            case Opcodes.I2L: return "int-to-long " + T1 + ", " + T1;
            case Opcodes.I2F: return "int-to-float " + T1 + ", " + T1;
            case Opcodes.I2D: return "int-to-double " + T1 + ", " + T1;
            case Opcodes.L2I: return "long-to-int " + T1 + ", " + T1;
            case Opcodes.L2F: return "long-to-float " + T1 + ", " + T1;
            case Opcodes.L2D: return "long-to-double " + T1 + ", " + T1;
            case Opcodes.F2I: return "float-to-int " + T1 + ", " + T1;
            case Opcodes.F2L: return "float-to-long " + T1 + ", " + T1;
            case Opcodes.F2D: return "float-to-double " + T1 + ", " + T1;
            case Opcodes.D2I: return "double-to-int " + T1 + ", " + T1;
            case Opcodes.D2L: return "double-to-long " + T1 + ", " + T1;
            case Opcodes.D2F: return "double-to-float " + T1 + ", " + T1;
            case Opcodes.I2B: return "int-to-byte " + T1 + ", " + T1;
            case Opcodes.I2C: return "int-to-char " + T1 + ", " + T1;
            case Opcodes.I2S: return "int-to-short " + T1 + ", " + T1;
            case Opcodes.LCMP: return "cmp-long " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.FCMPL: return "cmpl-float " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.FCMPG: return "cmpg-float " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.DCMPL: return "cmpl-double " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.DCMPG: return "cmpg-double " + T2 + ", " + T2 + ", " + T1;
            case Opcodes.IFEQ: case Opcodes.IFNE: case Opcodes.IFLT: case Opcodes.IFGE: case Opcodes.IFGT: case Opcodes.IFLE:
                return "if-" + new String[]{"eq", "ne", "lt", "ge", "gt", "le"}[op - Opcodes.IFEQ] + "z " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.IFNULL: return "if-eqz " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.IFNONNULL: return "if-nez " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.IF_ICMPEQ: case Opcodes.IF_ICMPNE: case Opcodes.IF_ICMPLT: case Opcodes.IF_ICMPGE: case Opcodes.IF_ICMPGT: case Opcodes.IF_ICMPLE:
                return "if-" + new String[]{"eq", "ne", "lt", "ge", "gt", "le"}[op - Opcodes.IF_ICMPEQ] + " " + T2 + ", " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.IF_ACMPEQ: return "if-eq " + T2 + ", " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.IF_ACMPNE: return "if-ne " + T2 + ", " + T1 + ", " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.GOTO: return "goto/32 " + lab.apply(((JumpInsnNode) in).label);
            case Opcodes.TABLESWITCH: {
                TableSwitchInsnNode t = (TableSwitchInsnNode) in;
                String pl = ":ps" + System.identityHashCode(t);
                StringBuilder p = new StringBuilder("    " + pl + "\n    .packed-switch " + t.min + "\n");
                for (LabelNode l : t.labels) p.append("        ").append(lab.apply(l)).append('\n');
                p.append("    .end packed-switch\n");
                payloads.add(p.toString());
                return "packed-switch " + T1 + ", " + pl + "\n    goto/32 " + lab.apply(t.dflt);
            }
            case Opcodes.LOOKUPSWITCH: {
                LookupSwitchInsnNode t = (LookupSwitchInsnNode) in;
                String pl = ":ss" + System.identityHashCode(t);
                StringBuilder p = new StringBuilder("    " + pl + "\n    .sparse-switch\n");
                for (int i = 0; i < t.keys.size(); i++) p.append("        ").append(t.keys.get(i)).append(" -> ").append(lab.apply(t.labels.get(i))).append('\n');
                p.append("    .end sparse-switch\n");
                payloads.add(p.toString());
                return "sparse-switch " + T1 + ", " + pl + "\n    goto/32 " + lab.apply(t.dflt);
            }
            case Opcodes.IRETURN: case Opcodes.FRETURN: return "return " + T1;
            case Opcodes.LRETURN: case Opcodes.DRETURN: return "return-wide " + T1;
            case Opcodes.ARETURN: return "return-object " + T1;
            case Opcodes.RETURN: return "return-void";
            case Opcodes.GETSTATIC: case Opcodes.PUTSTATIC: case Opcodes.GETFIELD: case Opcodes.PUTFIELD: {
                FieldInsnNode n = (FieldInsnNode) in;
                String ref = "L" + n.owner + ";->" + n.name + ":" + n.desc;
                String sfx = suffix(n.desc);
                if (op == Opcodes.GETSTATIC) return "sget" + sfx + " " + push + ", " + ref;
                if (op == Opcodes.PUTSTATIC) return "sput" + sfx + " " + T1 + ", " + ref;
                if (op == Opcodes.GETFIELD) return "iget" + sfx + " " + T1 + ", " + T1 + ", " + ref;
                return "iput" + sfx + " " + T1 + ", " + T2 + ", " + ref;
            }
            case Opcodes.INVOKEVIRTUAL: case Opcodes.INVOKESPECIAL: case Opcodes.INVOKESTATIC: case Opcodes.INVOKEINTERFACE: {
                MethodInsnNode n = (MethodInsnNode) in;
                Type[] args = Type.getArgumentTypes(n.desc);
                int cnt = args.length + (op == Opcodes.INVOKESTATIC ? 0 : 1);
                StringBuilder regs = new StringBuilder();
                for (int i = sz - cnt; i < sz; i++) {
                    if (regs.length() > 0) regs.append(", ");
                    regs.append(S.apply(i));
                    if (V.apply(i).getSize() == 2) regs.append(", v").append(off[i] + 1);
                }
                String kind = op == Opcodes.INVOKESTATIC ? "static" : op == Opcodes.INVOKEINTERFACE ? "interface" : op == Opcodes.INVOKEVIRTUAL ? "virtual" : ("<init>".equals(n.name) || n.owner.equals(cn.name) ? "direct" : "super");
                String owner = n.owner.startsWith("[") ? n.owner : "L" + n.owner + ";";
                String call = "invoke-" + kind + " {" + regs + "}, " + owner + "->" + n.name + n.desc;
                Type rt = Type.getReturnType(n.desc);
                if (rt.getSort() == Type.VOID) return call;
                String dst = S.apply(sz - cnt);
                String mr = rt.getSize() == 2 ? "move-result-wide" : (rt.getSort() == Type.OBJECT || rt.getSort() == Type.ARRAY) ? "move-result-object" : "move-result";
                return call + "\n    " + mr + " " + dst;
            }
            case Opcodes.NEW: return "new-instance " + push + ", L" + ((TypeInsnNode) in).desc + ";";
            case Opcodes.NEWARRAY: {
                String[] tt = {null, null, null, null, "[Z", "[C", "[F", "[D", "[B", "[S", "[I", "[J"};
                return "new-array " + T1 + ", " + T1 + ", " + tt[((IntInsnNode) in).operand];
            }
            case Opcodes.ANEWARRAY: {
                String d = ((TypeInsnNode) in).desc;
                return "new-array " + T1 + ", " + T1 + ", [" + (d.startsWith("[") ? d : "L" + d + ";");
            }
            case Opcodes.ARRAYLENGTH: return "array-length " + T1 + ", " + T1;
            case Opcodes.ATHROW: return "throw " + T1;
            case Opcodes.MONITORENTER: return "monitor-enter " + T1;
            case Opcodes.MONITOREXIT: return "monitor-exit " + T1;
            case Opcodes.CHECKCAST: {
                String d = ((TypeInsnNode) in).desc;
                return "check-cast " + T1 + ", " + (d.startsWith("[") ? d : "L" + d + ";");
            }
            case Opcodes.INSTANCEOF: {
                String d = ((TypeInsnNode) in).desc;
                return "instance-of " + T1 + ", " + T1 + ", " + (d.startsWith("[") ? d : "L" + d + ";");
            }
            default: throw new Exception("op " + op);
        }
    }

    /** 方法体换成：参数装箱 → V.i(编号, this, Object[]) → 返回值拆箱 */
    static void stub(String inJar, String outJar, String vcls, String list) throws Exception {
        Map<String, Integer> ids = new HashMap<>();
        for (String l : new String(java.nio.file.Files.readAllBytes(new File(list).toPath()), "UTF-8").split("\n")) {
            String[] p = l.trim().split(" ");
            if (p.length == 4) ids.put(p[0] + " " + p[1] + " " + p[2], Integer.parseInt(p[3]));
        }
        ZipFile in = new ZipFile(inJar);
        ZipOutputStream out = new ZipOutputStream(new FileOutputStream(outJar));
        int n = 0;
        for (Enumeration<? extends ZipEntry> en = in.entries(); en.hasMoreElements(); ) {
            ZipEntry e = en.nextElement();
            if (e.isDirectory()) continue;
            byte[] b = read(in.getInputStream(e));
            if (e.getName().endsWith(".class")) {
                ClassNode cn = new ClassNode();
                new ClassReader(b).accept(cn, 0);
                boolean touched = false;
                for (MethodNode m : cn.methods) {
                    Integer id = ids.get(cn.name + " " + m.name + " " + m.desc);
                    if (id == null) continue;
                    m.instructions.clear();
                    m.tryCatchBlocks.clear();
                    if (m.localVariables != null) m.localVariables.clear();
                    InsnList L = m.instructions;
                    boolean st = (m.access & Opcodes.ACC_STATIC) != 0;
                    Type[] args = Type.getArgumentTypes(m.desc);
                    L.add(new LdcInsnNode(id));
                    if (st) L.add(new InsnNode(Opcodes.ACONST_NULL));
                    else L.add(new VarInsnNode(Opcodes.ALOAD, 0));
                    L.add(new LdcInsnNode(args.length));
                    L.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
                    int slot = st ? 0 : 1;
                    for (int i = 0; i < args.length; i++) {
                        L.add(new InsnNode(Opcodes.DUP));
                        L.add(new LdcInsnNode(i));
                        Type t = args[i];
                        L.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), slot));
                        box(L, t);
                        L.add(new InsnNode(Opcodes.AASTORE));
                        slot += t.getSize();
                    }
                    L.add(new MethodInsnNode(Opcodes.INVOKESTATIC, vcls, "i", "(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false));
                    Type rt = Type.getReturnType(m.desc);
                    if (rt.getSort() == Type.VOID) {
                        L.add(new InsnNode(Opcodes.POP));
                        L.add(new InsnNode(Opcodes.RETURN));
                    } else {
                        unbox(L, rt);
                        L.add(new InsnNode(rt.getOpcode(Opcodes.IRETURN)));
                    }
                    m.maxStack = 0;
                    touched = true;
                    n++;
                }
                if (touched) {
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                    cn.accept(cw);
                    b = cw.toByteArray();
                }
            }
            out.putNextEntry(new ZipEntry(e.getName()));
            out.write(b);
            out.closeEntry();
        }
        in.close();
        out.close();
        System.out.println("{\"stubbed\":" + n + "}");
    }

    static final String[][] BOX = {{"Z", "java/lang/Boolean", "booleanValue"}, {"B", "java/lang/Byte", "byteValue"}, {"C", "java/lang/Character", "charValue"}, {"S", "java/lang/Short", "shortValue"}, {"I", "java/lang/Integer", "intValue"}, {"J", "java/lang/Long", "longValue"}, {"F", "java/lang/Float", "floatValue"}, {"D", "java/lang/Double", "doubleValue"}};

    static void box(InsnList L, Type t) {
        for (String[] b : BOX) if (b[0].equals(t.getDescriptor())) L.add(new MethodInsnNode(Opcodes.INVOKESTATIC, b[1], "valueOf", "(" + b[0] + ")L" + b[1] + ";", false));
    }

    static void unbox(InsnList L, Type t) {
        for (String[] b : BOX)
            if (b[0].equals(t.getDescriptor())) {
                L.add(new TypeInsnNode(Opcodes.CHECKCAST, b[1]));
                L.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, b[1], b[2], "()" + b[0], false));
                return;
            }
        L.add(new TypeInsnNode(Opcodes.CHECKCAST, t.getSort() == Type.ARRAY ? t.getDescriptor() : t.getInternalName()));
    }
}
