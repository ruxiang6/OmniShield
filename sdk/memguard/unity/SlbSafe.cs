// SlbSafe.cs：关键数值内存保护（游戏招标 GM-091「关键内存加密 / 隐藏，防搜索定位数值」）——Unity / C# 版，与 sdk/memguard 的 C / Java 版同一原理。
// 兼容 C# 7.3（Unity 2019 起），无依赖，放进 Assets/ 任意目录即可。
//
//   using SlbShield;
//   SafeInt gold = 100;            // 金币、血量、分数、体力、倍率……（替换 int gold）
//   gold += 50; gold++;            // 运算符照常用
//   int g = gold;                  // 读取（被改即触发回调，并恢复为改前的合法值）；也可 gold.Get() / gold.Set(v)
//   取值写成方法而不是属性：Newtonsoft.Json / System.Text.Json 默认序列化公开属性，属性会把明文写进存档
//   SlbSafe.OnTamper += what => { 上报 / 封号 / 退出 };
//   SlbSafe.Honeypot = false;      // 关掉明文诱饵（内存里不留任何明文）
//
// 原理：值与每个实例自己的随机密钥异或后存放（每次写入换新密钥），GameGuardian / 八门神器 / Cheat Engine 按数值搜不到，
//       「变大 / 变小 / 未变」模糊搜索也追不上；另存校验值，密文或密钥被改，读取时校验不符 → 回调 + 恢复；
//       默认再放一份明文诱饵给修改器搜，诱饵被改（有人在用修改器）→ 回调，真实值不受影响。
// 结构体默认值（全 0，例如新建的字段 / 数组元素）视为 0，不算篡改。[Serializable]：Unity 序列化（Inspector / 存档）保存的也是密文。
using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace SlbShield
{
    public static class SlbSafe
    {
        /// <summary>检测到内存被改时触发（参数：类型名）。回调里抛出的异常会被吞掉</summary>
        public static event Action<string> OnTamper;
        /// <summary>是否放明文诱饵（默认放）：关掉后内存里不留任何明文，但发现不了「改了诱饵」</summary>
        public static bool Honeypot = true;

        static long seed = unchecked(DateTime.UtcNow.Ticks ^ (long)((ulong)Environment.TickCount * 0x9E3779B97F4A7C15UL));

        // 不接收 object 参数：结构体传进来会装箱，每次写入都产生 GC 分配（实测 72 字节 / 次）
        internal static ulong Rand()
        {
            long s = Interlocked.Add(ref seed, unchecked((long)0x9E3779B97F4A7C15UL));
            ulong z = (ulong)s ^ (ulong)System.Diagnostics.Stopwatch.GetTimestamp();
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            z ^= z >> 31;
            return z == 0 ? 0x5DEECE66DUL : z;
        }

        internal static ulong Mix(ulong c, ulong k)
        {
            ulong z = unchecked(c * 0xD6E8FEB86659FD93UL ^ (k + 0x632BE59BD9B4E019UL));
            z = unchecked((z ^ (z >> 32)) * 0x9E3779B97F4A7C15UL);
            return z ^ (z >> 29);
        }

        internal static void Fire(string what)
        {
            var cb = OnTamper;
            if (cb == null) return;
            try { cb(what); } catch { }
        }
    }

    /// <summary>float ↔ int 位模式互转（不分配内存，游戏热路径不产生 GC）</summary>
    [StructLayout(LayoutKind.Explicit)]
    internal struct FloatBits
    {
        [FieldOffset(0)] public float f;
        [FieldOffset(0)] public uint u;
    }

    /// <summary>64 位位模式存储（所有类型共用）</summary>
    [Serializable]
    public struct SafeBox
    {
        public ulong c, k, h, last, lk, bait;
        public bool hasBait;

        internal void Put(ulong v)
        {
            k = SlbSafe.Rand();
            c = v ^ k;
            h = SlbSafe.Mix(c, k);
            lk = SlbSafe.Rand();
            last = v ^ lk;
            hasBait = SlbSafe.Honeypot;
            bait = hasBait ? v : 0;
        }

        internal ulong Take(string what)
        {
            if (c == 0 && k == 0 && h == 0 && lk == 0) return 0; // 结构体默认值：未赋值，视为 0
            if (SlbSafe.Mix(c, k) != h)
            {
                SlbSafe.Fire(what);
                ulong v0 = last ^ lk;
                Put(v0);
                return v0;
            }
            ulong v = c ^ k;
            if (hasBait && bait != v)
            {
                SlbSafe.Fire(what);
                bait = v;
            }
            return v;
        }
    }

    [Serializable]
    public struct SafeInt : IEquatable<SafeInt>, IComparable<SafeInt>
    {
        public SafeBox box;
        public SafeInt(int v) { box = default(SafeBox); box.Put((ulong)(uint)v); }
        public int Get() { return (int)(uint)box.Take("int"); }
        public void Set(int value) { box.Put((ulong)(uint)value); }
        public static implicit operator SafeInt(int v) { return new SafeInt(v); }
        public static implicit operator int(SafeInt s) { return s.Get(); }
        public static SafeInt operator +(SafeInt a, int b) { return new SafeInt(a.Get() + b); }
        public static SafeInt operator -(SafeInt a, int b) { return new SafeInt(a.Get() - b); }
        public static SafeInt operator *(SafeInt a, int b) { return new SafeInt(a.Get() * b); }
        public static SafeInt operator /(SafeInt a, int b) { return new SafeInt(a.Get() / b); }
        public static SafeInt operator ++(SafeInt a) { return new SafeInt(a.Get() + 1); }
        public static SafeInt operator --(SafeInt a) { return new SafeInt(a.Get() - 1); }
        public bool Equals(SafeInt o) { return Get() == o.Get(); }
        public override bool Equals(object o) { return o is SafeInt && Equals((SafeInt)o); }
        public override int GetHashCode() { return Get().GetHashCode(); }
        public int CompareTo(SafeInt o) { return Get().CompareTo(o.Get()); }
        public override string ToString() { return Get().ToString(); }
    }

    [Serializable]
    public struct SafeLong : IEquatable<SafeLong>, IComparable<SafeLong>
    {
        public SafeBox box;
        public SafeLong(long v) { box = default(SafeBox); box.Put((ulong)v); }
        public long Get() { return (long)box.Take("long"); }
        public void Set(long value) { box.Put((ulong)value); }
        public static implicit operator SafeLong(long v) { return new SafeLong(v); }
        public static implicit operator long(SafeLong s) { return s.Get(); }
        public static SafeLong operator +(SafeLong a, long b) { return new SafeLong(a.Get() + b); }
        public static SafeLong operator -(SafeLong a, long b) { return new SafeLong(a.Get() - b); }
        public static SafeLong operator *(SafeLong a, long b) { return new SafeLong(a.Get() * b); }
        public static SafeLong operator /(SafeLong a, long b) { return new SafeLong(a.Get() / b); }
        public static SafeLong operator ++(SafeLong a) { return new SafeLong(a.Get() + 1); }
        public static SafeLong operator --(SafeLong a) { return new SafeLong(a.Get() - 1); }
        public bool Equals(SafeLong o) { return Get() == o.Get(); }
        public override bool Equals(object o) { return o is SafeLong && Equals((SafeLong)o); }
        public override int GetHashCode() { return Get().GetHashCode(); }
        public int CompareTo(SafeLong o) { return Get().CompareTo(o.Get()); }
        public override string ToString() { return Get().ToString(); }
    }

    [Serializable]
    public struct SafeFloat : IEquatable<SafeFloat>, IComparable<SafeFloat>
    {
        public SafeBox box;
        public SafeFloat(float v) { box = default(SafeBox); var b = new FloatBits(); b.f = v; box.Put(b.u); }
        public float Get() { var b = new FloatBits(); b.u = (uint)box.Take("float"); return b.f; }
        public void Set(float value) { var b = new FloatBits(); b.f = value; box.Put(b.u); }
        public static implicit operator SafeFloat(float v) { return new SafeFloat(v); }
        public static implicit operator float(SafeFloat s) { return s.Get(); }
        public static SafeFloat operator +(SafeFloat a, float b) { return new SafeFloat(a.Get() + b); }
        public static SafeFloat operator -(SafeFloat a, float b) { return new SafeFloat(a.Get() - b); }
        public static SafeFloat operator *(SafeFloat a, float b) { return new SafeFloat(a.Get() * b); }
        public static SafeFloat operator /(SafeFloat a, float b) { return new SafeFloat(a.Get() / b); }
        public bool Equals(SafeFloat o) { return Get().Equals(o.Get()); }
        public override bool Equals(object o) { return o is SafeFloat && Equals((SafeFloat)o); }
        public override int GetHashCode() { return Get().GetHashCode(); }
        public int CompareTo(SafeFloat o) { return Get().CompareTo(o.Get()); }
        public override string ToString() { return Get().ToString(); }
    }

    [Serializable]
    public struct SafeDouble : IEquatable<SafeDouble>, IComparable<SafeDouble>
    {
        public SafeBox box;
        public SafeDouble(double v) { box = default(SafeBox); box.Put((ulong)BitConverter.DoubleToInt64Bits(v)); }
        public double Get() { return BitConverter.Int64BitsToDouble((long)box.Take("double")); }
        public void Set(double value) { box.Put((ulong)BitConverter.DoubleToInt64Bits(value)); }
        public static implicit operator SafeDouble(double v) { return new SafeDouble(v); }
        public static implicit operator double(SafeDouble s) { return s.Get(); }
        public static SafeDouble operator +(SafeDouble a, double b) { return new SafeDouble(a.Get() + b); }
        public static SafeDouble operator -(SafeDouble a, double b) { return new SafeDouble(a.Get() - b); }
        public static SafeDouble operator *(SafeDouble a, double b) { return new SafeDouble(a.Get() * b); }
        public static SafeDouble operator /(SafeDouble a, double b) { return new SafeDouble(a.Get() / b); }
        public bool Equals(SafeDouble o) { return Get().Equals(o.Get()); }
        public override bool Equals(object o) { return o is SafeDouble && Equals((SafeDouble)o); }
        public override int GetHashCode() { return Get().GetHashCode(); }
        public int CompareTo(SafeDouble o) { return Get().CompareTo(o.Get()); }
        public override string ToString() { return Get().ToString(); }
    }

    [Serializable]
    public struct SafeBool : IEquatable<SafeBool>
    {
        public SafeBox box;
        public SafeBool(bool v) { box = default(SafeBox); box.Put(v ? 1UL : 0UL); }
        public bool Get() { return box.Take("bool") != 0; }
        public void Set(bool value) { box.Put(value ? 1UL : 0UL); }
        public static implicit operator SafeBool(bool v) { return new SafeBool(v); }
        public static implicit operator bool(SafeBool s) { return s.Get(); }
        public bool Equals(SafeBool o) { return Get() == o.Get(); }
        public override bool Equals(object o) { return o is SafeBool && Equals((SafeBool)o); }
        public override int GetHashCode() { return Get().GetHashCode(); }
        public override string ToString() { return Get().ToString(); }
    }
}
