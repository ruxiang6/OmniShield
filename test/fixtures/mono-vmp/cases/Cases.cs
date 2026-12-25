// Mono 代码虚拟化测试用例（test/android-mono-vmp.mjs）：覆盖解释器支持的 IL 语义，原版与虚拟化版运行结果必须逐字一致
using System;
using System.Collections.Generic;
using System.Text;

namespace VmCases
{
    public enum Color : byte { Red = 1, Green = 2, Blue = 200 }
    public enum Big : long { A = 1, B = 5000000000L }

    public struct Pt
    {
        public int X, Y;
        public Pt(int x, int y) { X = x; Y = y; }
        public int Sum() { return X + Y; }
        public override string ToString() { return "(" + X + "," + Y + ")"; }
    }

    public interface IShape { double Area(); string Name { get; } }
    public abstract class Shape : IShape
    {
        public abstract double Area();
        public virtual string Name { get { return "shape"; } }
    }
    public class Rect : Shape
    {
        public double W, H;
        public Rect(double w, double h) { W = w; H = h; }
        public override double Area() { return W * H; }
        public override string Name { get { return "rect"; } }
    }
    public sealed class Circle : Shape
    {
        public double R;
        public Circle(double r) { R = r; }
        public override double Area() { return Math.PI * R * R; }
    }

    public class Account
    {
        public static int Created;
        public static string Bank = "SLB";
        public string Owner;
        public long Balance;
        public Color Tier;
        public Account(string owner, long bal) { Owner = owner; Balance = bal; Created++; }
        public long Deposit(long v) { if (v <= 0) throw new ArgumentException("bad amount " + v); Balance += v; return Balance; }
        public string Describe() { return Bank + ":" + Owner + "=" + Balance + "/" + Tier; }
    }

    public static class Calc
    {
        // 整数 / 长整数 / 无符号
        public static int IntOps(int a, int b) { int r = a * b + a / b - a % b; r ^= a << 3; r |= b >> 1; r &= ~0x10; return unchecked(r + int.MaxValue); }
        public static uint UIntOps(uint a, uint b) { return (a / b) + (a % b) * 7u + (a >> 5) + (uint)(-(int)b); }
        public static long LongOps(long a, long b) { long r = a * b - (a / (b | 1)) + (a % 97); return r ^ (r >> 13) ^ ((long)(ulong)a >> 60); }
        public static ulong ULongOps(ulong a, ulong b) { return a / (b | 1) + (a >> 3) * b; }
        public static int Shifts(int a, int s) { return (a << s) + (a >> s) + (int)((uint)a >> s); }
        public static string Checked(int a, int b) { try { return "ok" + CheckedAdd(a, b); } catch (OverflowException) { return "overflow"; } }
        public static int CheckedAdd(int a, int b) { return checked(a + b); }
        public static long CheckedMulLong(long a, long b) { return checked(a * b); }
        public static byte CheckedByte(int v) { return checked((byte)v); }
        // 浮点
        public static double Doubles(double a, double b) { double r = a / b + Math.Sqrt(Math.Abs(a)) - a % b; return r * 1.5 - (float)(a / 3); }
        public static string NanCompare(double a) { bool lt = a < 1, gt = a > 1, eq = a == a, ne = a != a; return lt + "," + gt + "," + eq + "," + ne + "," + (a >= 1) + "," + !(a < 1); }
        public static float Floats(float a, float b) { return a * b / 3f + (float)Math.Floor(a); }
        // 转换
        public static string Convs(int v, double d) { return (byte)v + "," + (sbyte)v + "," + (short)v + "," + (ushort)v + "," + (char)(v & 0x7f) + "," + (uint)v + "," + (long)v + "," + (ulong)(uint)v + "," + (int)d + "," + (long)d + "," + (float)d + "," + (uint)d + "," + (byte)d + "," + (double)(uint)v; }
        // 分支 / switch / 循环
        public static string Classify(int n)
        {
            switch (n)
            {
                case 0: return "zero";
                case 1: return "one";
                case 2: case 3: return "few";
                case 4: return "four";
                case 7: return "seven";
                default: return n < 0 ? "neg" : n > 100 ? "huge" : "many";
            }
        }
        public static int StrSwitch(string s)
        {
            switch (s)
            {
                case "alpha": return 1; case "beta": return 2; case "gamma": return 3; case "delta": return 4;
                case "epsilon": return 5; case "zeta": return 6; case "eta": return 7; case "theta": return 8;
                default: return s == null ? -1 : s.Length;
            }
        }
        public static long Loops(int n) { long s = 0; for (int i = 0; i < n; i++) { if (i % 3 == 0) continue; s += i * i; if (s > 100000) break; } int j = n; while (j > 0) { s -= j; j -= 2; } do { s++; } while (s % 5 != 0); return s; }
        // 数组
        public static string Arrays(int n)
        {
            int[] a = new int[n]; byte[] b = new byte[n]; double[] d = new double[3]; string[] s = new string[2]; long[] l = { 1, 2, 3 }; char[] c = { 'x', 'y' };
            for (int i = 0; i < n; i++) { a[i] = i * i - 3; b[i] = (byte)(i * 70); }
            d[1] = 2.5; s[0] = "p"; s[1] = s[0] + "q"; l[2] += a.Length; c[1]++;
            int[][] jag = new int[2][]; jag[0] = new int[] { 9, 8 }; jag[1] = a;
            int sum = 0; foreach (int v in a) sum += v;
            return sum + "|" + b[n - 1] + "|" + d[1] + "|" + s[1] + "|" + l[2] + "|" + new string(c) + "|" + jag[0][1] + jag[1].Length + "|" + a.Length;
        }
        public static string ArrayErrors(int i) { try { int[] a = new int[2]; return "v" + a[i]; } catch (IndexOutOfRangeException) { return "oob"; } }
        // 字符串
        public static string Strings(string a, int n)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < n; i++) sb.Append(a[i % a.Length]).Append(i);
            string s = sb.ToString();
            return s.Substring(1, 4).ToUpper() + "|" + s.IndexOf('1') + "|" + string.Format("{0}-{1:X}", n, n * 255) + "|" + n.ToString() + "|" + (3.25).ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + string.Concat(a, a) + "|" + (a == "key") + "|" + 'z'.ToString();
        }
        // 对象 / 字段 / 虚调用 / 接口
        public static string Objects(int n)
        {
            var acc = new Account("ann", 100);
            acc.Tier = Color.Blue;
            acc.Deposit(n);
            Account.Created += 10;
            Account.Bank = Account.Bank + "!";
            IShape[] shapes = { new Rect(2, 3), new Circle(1), new Rect(n, 0.5) };
            double total = 0; string names = "";
            foreach (IShape sh in shapes) { total += sh.Area(); names += sh.Name; }
            Shape s0 = (Shape)shapes[0];
            object o = shapes[1];
            string kind = (o is Rect) + "," + (o as Circle != null) + "," + (o is IShape);
            return acc.Describe() + "|" + Account.Created + "|" + Math.Round(total, 6) + "|" + names + "|" + s0.Area() + "|" + kind;
        }
        public static string Structs(int a, int b)
        {
            Pt p = new Pt(a, b);
            Pt q = default(Pt);
            object boxed = p;
            Pt back = (Pt)boxed;
            return p.ToString() + "|" + back.X + "|" + q.Y + "|" + ((Pt)boxed).Y;
        }
        public static string Enums(int v)
        {
            Color c = (Color)v;
            Big g = Big.B;
            string r = c.ToString() + "," + (int)c + "," + (c == Color.Blue) + "," + (long)g + "," + g;
            switch (c) { case Color.Red: r += ",r"; break; case Color.Blue: r += ",b"; break; default: r += ",?"; break; }
            object o = c;
            return r + "," + (o is Color) + "," + (Color)o;
        }
        public static string Boxing(int v)
        {
            object o = v; object b = v > 0; object ch = 'q'; object d = 1.5; object l = (long)v * 3;
            int back = (int)o; bool bb = (bool)b;
            string r = back + "," + bb + "," + ch + "," + d + "," + l + "," + (o is int) + "," + (o is long) + "," + (b is bool) + "," + (ch is char);
            try { long bad = (long)o; r += ",nocast" + bad; } catch (InvalidCastException) { r += ",cast"; }
            return r;
        }
        public static string Generics(int n)
        {
            var list = new List<int>();
            for (int i = 0; i < n; i++) list.Add(i * 3);
            list.Remove(3);
            var dict = new Dictionary<string, int>();
            dict["a"] = 1; dict["b"] = list.Count;
            int s = 0; for (int i = 0; i < list.Count; i++) s += list[i];
            return list.Count + "," + s + "," + dict["b"] + "," + dict.ContainsKey("c") + "," + list.Contains(6);
        }
        // 调用其他方法、递归、异常
        public static int Fib(int n) { return n < 2 ? n : Fib(n - 1) + Fib(n - 2); }
        public static string Throws(int v) { if (v < 0) throw new ArgumentOutOfRangeException("v", "negative"); return "fine" + v; }
        public static string Deep(int v) { return Throws(v) + "/" + new Account("x", 1).Deposit(v); }
        public static string NullRef(Account a) { return a.Owner; }
        // 小类型参数 / 返回值
        public static byte SmallTypes(byte b, sbyte sb, short s, ushort us, char c, bool f) { int r = b + sb + s + us + c + (f ? 1 : 0); return (byte)r; }
        public static bool IsEven(long v) { return (v & 1) == 0; }
        public static char NextChar(char c) { return (char)(c + 1); }
        public static Color Promote(Color c) { return c == Color.Red ? Color.Green : Color.Blue; }
        // 实例方法（this）
        public static string Instance(int n) { var h = new Hasher(n); h.Feed("abc"); h.Feed("xyz"); return h.Digest(); }
        // 仿签名：uint 运算、循环左移
        public static string SignOrder(string order, string key)
        {
            uint h = 2166136261u;
            string s = key + "|" + order;
            for (int i = 0; i < s.Length; i++) { h ^= s[i]; h *= 16777619u; h = (h << 7) | (h >> 25); }
            ulong mix = ((ulong)h << 32) | (uint)(h * 31);
            return h.ToString("x8") + ":" + (mix % 1000003);
        }
        // 含 try / catch：解释器不支持，应跳过并在报告里列出
        public static string WithTry(int v) { try { return "t" + (10 / v); } catch (DivideByZeroException) { return "div0"; } }
        // 异常处理：嵌套 try / finally、异常时执行 finally、rethrow、类型不匹配向外传播、循环里的 try + continue / break、using
        public static string Eh(int v)
        {
            var log = new StringBuilder();
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    try
                    {
                        if (i == v) throw new InvalidOperationException("io" + i);
                        if (i == 2) continue;
                        log.Append("t").Append(i);
                        if (i == 3 && v < 0) break;
                    }
                    catch (ArgumentException) { log.Append("A"); }
                    finally { log.Append("f").Append(i); }
                }
                catch (InvalidOperationException e) { log.Append("C:").Append(e.Message); }
                finally { log.Append("F"); }
            }
            return log.ToString();
        }
        public static string Rethrow(int v)
        {
            try { return Inner(v); }
            catch (FormatException e) { return "outer:" + e.Message; }
        }
        static string Inner(int v)
        {
            try { if (v > 0) throw new FormatException("fmt" + v); return "none"; }
            catch (FormatException) { if (v > 5) throw; return "inner"; }
        }
        public static int FinallyCount;
        public static string Propagate(int v)
        {
            try { return Level(v); }
            finally { FinallyCount++; }
        }
        static string Level(int v) { try { if (v == 1) throw new NotSupportedException("ns"); return "lv" + v; } catch (ArgumentException) { return "arg"; } }
        public static string Using(int v)
        {
            var d = new Disp();
            using (d) { if (v == 0) throw new ApplicationException("in-using"); }
            return "disposed=" + d.Disposed;
        }
        public const string SecretConst = "SECRET-IN-CONST";
        public static string Secret(int v) { return "SECRET-LITERAL-7731" + v; }
    }

    public class Disp : IDisposable { public bool Disposed; public void Dispose() { Disposed = true; } }

    public class Hasher
    {
        uint state;
        int count;
        public Hasher(int seed) { state = (uint)seed * 2654435761u; }
        public void Feed(string s) { for (int i = 0; i < s.Length; i++) { state = (state ^ s[i]) * 16777619u; count++; } }
        public string Digest() { return state.ToString("X8") + "#" + count; }
    }
}
