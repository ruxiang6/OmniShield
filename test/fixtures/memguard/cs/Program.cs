// Unity / C# 版（sdk/memguard/unity/SlbSafe.cs）单元测试：与 C / Java 版同样的检查，外加结构体默认值、序列化后是密文、读写不产生 GC 分配
using System;
using SlbShield;

static class P
{
    static int fired;

    static bool Contains(SafeBox b, ulong v, bool withBait)
    {
        ulong[] f = withBait ? new[] { b.c, b.k, b.h, b.last, b.lk, b.bait } : new[] { b.c, b.k, b.h, b.last, b.lk };
        foreach (var x in f) if (x == v || (x & 0xffffffffUL) == (v & 0xffffffffUL) || (x >> 32) == (v & 0xffffffffUL)) return true;
        return false;
    }

    static int Main()
    {
        SlbSafe.OnTamper += w => fired++;
        int bad = 0;
        // 1. 正确性：随机运算与明文一致
        var r = new Random(7);
        SafeInt si = 0; SafeLong sl = 0L; SafeFloat sf = 0f; SafeDouble sd = 0.0;
        int pi = 0; long pl = 0; float pf = 0; double pd = 0;
        for (int i = 0; i < 10000; i++)
        {
            int x = r.Next(int.MinValue, int.MaxValue);
            pi = unchecked(pi + x); si = unchecked(si + x);
            pl += (long)x * 977; sl += (long)x * 977;
            pf += x / 7.0f; sf += x / 7.0f;
            pd += x / 3.0; sd += x / 3.0;
        }
        if (pi != si || pl != sl || pf != sf || pd != sd || fired != 0) bad |= 1;
        // 2. 同值两次写入密文不同
        SafeInt a = 123456789, b = 123456789;
        if (a.box.c == b.box.c) bad |= 2;
        // 3. 除诱饵外没有明文
        if (Contains(a.box, 123456789UL, false)) bad |= 4;
        // 4. 改诱饵：真实值不变，回调
        a.box.bait = 999;
        if (a.Get() != 123456789 || fired != 1) bad |= 8;
        // 5. 改密文：校验不符，回调，恢复
        a.box.c ^= 0x10;
        if (a.Get() != 123456789 || fired != 2) bad |= 16;
        // 6. 之后正常读写不误报；运算符
        a.Set(5); a++; a += 10; a *= 2;
        SafeBool flag = true;
        if (a != 32 || !flag || fired != 2) bad |= 32;
        // 7. 结构体默认值视为 0，不误报
        var arr = new SafeInt[4];
        if (arr[2] != 0 || fired != 2) bad |= 64;
        // 8. 关诱饵：不留明文
        SlbSafe.Honeypot = false;
        SafeInt z = 42;
        if (z.box.hasBait || z.box.bait != 0 || z != 42 || Contains(z.box, 42, true)) bad |= 128;
        SlbSafe.Honeypot = true;
        // 9. 序列化（Unity 存档 / Inspector 也是保存字段）：只有密文，读回值一致
        var opt = new System.Text.Json.JsonSerializerOptions { IncludeFields = true };
        SlbSafe.Honeypot = false;
        SafeInt gold = 987654;
        SlbSafe.Honeypot = true;
        string json = System.Text.Json.JsonSerializer.Serialize(gold, opt);
        var back = System.Text.Json.JsonSerializer.Deserialize<SafeInt>(json, opt);
        if (json.Contains("987654") || back != 987654 || fired != 2) { bad |= 256; Console.WriteLine($"JSON {json} back={back.Get()} fired={fired}"); }
        // 10. 读写不产生 GC 分配；耗时
        SafeFloat hp = 100f;
        for (int i = 0; i < 1000; i++) hp += 0.5f; // 预热
        long before = GC.GetAllocatedBytesForCurrentThread();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 1000000; i++) hp += 0.25f;
        sw.Stop();
        long alloc = GC.GetAllocatedBytesForCurrentThread() - before;
        double ns = sw.Elapsed.TotalMilliseconds * 1e6 / 1000000;
        if (alloc > 1024) bad |= 512; // 100 万次读写总分配不超过 1 KB（只有计时器等一次性开销）
        Console.WriteLine($"RESULT {bad} fired={fired} alloc={alloc} ns/op={ns:F1}");
        return bad;
    }
}
