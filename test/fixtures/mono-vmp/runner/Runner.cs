// Mono 代码虚拟化测试运行器：逐个调用用例并打印结果（异常打印类型与消息），原版与虚拟化版输出逐行比对
using System;
using System.Globalization;
using System.Threading;
using VmCases;

static class Runner
{
    static void P(string name, Func<object> f)
    {
        string r;
        try { r = Convert.ToString(f(), CultureInfo.InvariantCulture); }
        catch (Exception e) { r = "EX " + e.GetType().Name + ": " + e.Message; }
        Console.WriteLine(name + " = " + r);
    }

    static void Main()
    {
        Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
        int[] ints = { 0, 1, -1, 7, -7, 13, 255, 256, -129, 65535, int.MaxValue, int.MinValue, 123456789 };
        foreach (int a in ints)
            foreach (int b in new[] { 1, -3, 7, 1000 })
            {
                P($"IntOps({a},{b})", () => Calc.IntOps(a, b));
                P($"UIntOps({a},{b})", () => Calc.UIntOps((uint)a, (uint)b));
                P($"LongOps({a},{b})", () => Calc.LongOps((long)a * 99991, b));
                P($"ULongOps({a},{b})", () => Calc.ULongOps((ulong)(long)a, (ulong)b));
                P($"Shifts({a},{b & 31})", () => Calc.Shifts(a, b & 31));
                P($"Checked({a},{b})", () => Calc.Checked(a, b * 1000000));
            }
        P("IntOps(div0)", () => Calc.IntOps(5, 0));
        P("CheckedMulLong", () => Calc.CheckedMulLong(long.MaxValue / 2, 3));
        P("CheckedByte(300)", () => Calc.CheckedByte(300));
        P("CheckedByte(200)", () => Calc.CheckedByte(200));
        foreach (double d in new[] { 0.0, -0.0, 1.0, -2.5, 3.75, 1e10, double.NaN, double.PositiveInfinity, double.NegativeInfinity, 2147483648.5, -2147483649.0, 4294967296.0 })
        {
            P($"Doubles({d})", () => Calc.Doubles(d, 1.25));
            P($"NanCompare({d})", () => Calc.NanCompare(d));
            P($"Floats({d})", () => Calc.Floats((float)d, 0.3f));
            foreach (int v in new[] { 0, -1, 300, 70000, -70000 }) P($"Convs({v},{d})", () => Calc.Convs(v, d));
        }
        foreach (int n in new[] { -5, 0, 1, 2, 3, 4, 5, 7, 99, 101 }) P($"Classify({n})", () => Calc.Classify(n));
        foreach (string s in new[] { "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "other", "", null }) P($"StrSwitch({s ?? "null"})", () => Calc.StrSwitch(s));
        foreach (int n in new[] { 0, 1, 10, 100, 1000 }) P($"Loops({n})", () => Calc.Loops(n));
        foreach (int n in new[] { 1, 4, 9 }) P($"Arrays({n})", () => Calc.Arrays(n));
        P("ArrayErrors(1)", () => Calc.ArrayErrors(1));
        P("ArrayErrors(5)", () => Calc.ArrayErrors(5));
        P("Strings", () => Calc.Strings("key", 12));
        P("Strings2", () => Calc.Strings("中文🙂", 5));
        P("Objects(7)", () => Calc.Objects(7));
        P("Objects(-1)", () => Calc.Objects(-1));
        P("Structs", () => Calc.Structs(3, -4));
        foreach (int v in new[] { 1, 2, 200, 9 }) P($"Enums({v})", () => Calc.Enums(v));
        foreach (int v in new[] { 5, -3 }) P($"Boxing({v})", () => Calc.Boxing(v));
        P("Generics(6)", () => Calc.Generics(6));
        P("Fib(15)", () => Calc.Fib(15));
        P("Deep(5)", () => Calc.Deep(5));
        P("Deep(-1)", () => Calc.Deep(-1));
        P("Deep(0)", () => Calc.Deep(0));
        P("NullRef", () => Calc.NullRef(null));
        P("SmallTypes", () => Calc.SmallTypes(250, -3, -300, 65000, 'A', true));
        P("IsEven", () => Calc.IsEven(-4) + "," + Calc.IsEven(7));
        P("NextChar", () => Calc.NextChar('y'));
        P("Promote", () => Calc.Promote(Color.Red) + "," + Calc.Promote(Color.Green));
        P("Instance(42)", () => Calc.Instance(42));
        P("SignOrder", () => Calc.SignOrder("order-10086&amount=99.5", "k3y"));
        P("WithTry(0)", () => Calc.WithTry(0));
        P("Secret(1)", () => Calc.Secret(1));
        foreach (int v in new[] { -1, 0, 1, 2, 3, 9 }) P($"Eh({v})", () => Calc.Eh(v));
        foreach (int v in new[] { 0, 3, 7 }) P($"Rethrow({v})", () => Calc.Rethrow(v));
        foreach (int v in new[] { 0, 1, 2 }) P($"Propagate({v})", () => Calc.Propagate(v) + "/" + Calc.FinallyCount);
        foreach (int v in new[] { 0, 1 }) P($"Using({v})", () => Calc.Using(v));
    }
}
