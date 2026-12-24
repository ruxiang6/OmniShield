// 本地存档加密与防回滚（游戏招标 GM-074）——Unity / C# 版。与 C 版 slb_save.h、Java 版 com.slbshield.save.SaveStore 格式完全一致，互相能读。
// C# 7.3、只用 .NET Standard 2.0 的 API（Unity 2018.3+ 的 API 范围），不依赖插件。
//
//   var store = new SlbSave.Store(Path.Combine(Application.persistentDataPath, "saves"), appKey, SystemInfo.deviceUniqueIdentifier);
//   store.UsePlayerPrefsMirror();                       // 台账代数镜像放 PlayerPrefs（加固时 PlayerPrefs 也会被透明加密）
//   store.Write("slot1", Encoding.UTF8.GetBytes(json));  // 原子写：临时文件 + 改名
//   var r = store.Read("slot1");                        // r.Status == SlbSave.Status.Ok 时 r.Data 是存档内容
//   store.OnViolation += (slot, status) => { 上报 / 处罚 };
//
// 原理、文件格式与限制见 sdk/savegame/README.md。
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SlbSave
{
    public enum Status { Ok = 0, Missing = 1, Tampered = 2, Rollback = 3, LedgerTampered = 4, IO = 5 }

    public struct Result
    {
        public Status Status;
        public byte[] Data;
    }

    /// <summary>服务端计数器（可选）：Min 返回服务端记录的最小计数器（不知道返回 0）；Commit 在写入成功后调用</summary>
    public interface ICounterSource
    {
        ulong Min(string slot);
        void Commit(string slot, ulong counter);
    }

    public sealed class Store
    {
        const int MaxSlots = 256;
        readonly string dir;
        readonly byte[] kenc, kmac;
        string mirrorFile;
#if UNITY_5_3_OR_NEWER
        bool usePrefs;
#endif
        ICounterSource counters;
        public event Action<string, Status> OnViolation;

        public Store(string dir, byte[] appKey, string deviceId)
        {
            if (appKey == null || appKey.Length < 16) throw new ArgumentException("appKey 至少 16 字节");
            this.dir = dir;
            Directory.CreateDirectory(dir);
            byte[] m = Hmac(appKey, Cat(U("slbsave-v1|"), U(deviceId ?? "")));
            kenc = Hmac(m, U("enc"));
            kmac = Hmac(m, U("mac"));
            Array.Clear(m, 0, m.Length);
        }

        public Store UseMirrorFile(string path)
        {
            mirrorFile = path;
#if UNITY_5_3_OR_NEWER
            usePrefs = false;
#endif
            return this;
        }
#if UNITY_5_3_OR_NEWER
        /// <summary>镜像放 PlayerPrefs（Android 上 PlayerPrefs 存在 SharedPreferences，加固时开启本地数据加密则同样是密文）</summary>
        public Store UsePlayerPrefsMirror() { usePrefs = true; mirrorFile = null; return this; }
#endif
        public Store SetCounterSource(ICounterSource c) { counters = c; return this; }

        // ── 对外接口 ─────────────────────────────────────
        public Status Write(string slot, byte[] data)
        {
            lock (this)
            {
                if (!SlotOk(slot) || data == null || data.Length > (64 << 20)) return Status.IO;
                var L = new Ledger();
                if (LedgerCheck(L) == Status.LedgerTampered) L = new Ledger();
                byte[] id = SlotId(slot);
                string key = Hex(id);
                ulong prev;
                ulong counter = (L.Cnt.TryGetValue(key, out prev) ? prev : 0UL) + 1;
                if (counters != null) { ulong mn = counters.Min(slot); if (mn >= counter) counter = mn + 1; }
                var b = new byte[44 + data.Length + 32];
                b[0] = (byte)'S'; b[1] = (byte)'L'; b[2] = (byte)'B'; b[3] = (byte)'S'; b[4] = 1;
                Buffer.BlockCopy(id, 0, b, 8, 8);
                Put64(b, 16, counter);
                var nonce = new byte[16];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(nonce);
                Buffer.BlockCopy(nonce, 0, b, 24, 16);
                Put32(b, 40, (uint)data.Length);
                Buffer.BlockCopy(data, 0, b, 44, data.Length);
                Xor(nonce, b, 44, data.Length);
                Buffer.BlockCopy(Hmac(kmac, Slice(b, 0, 44 + data.Length)), 0, b, 44 + data.Length, 32);
                if (!StoreFile(Path.Combine(dir, slot), b)) return Status.IO;
                L.Cnt[key] = counter;
                L.Gen++;
                bool bad;
                ulong mg = MirrorLoad(out bad);
                if (L.Gen <= mg) L.Gen = mg + 1;
                if (!LedgerSave(L)) return Status.IO;
                MirrorSave(L.Gen);
                if (counters != null) counters.Commit(slot, counter);
                return Status.Ok;
            }
        }

        public Result Read(string slot)
        {
            lock (this)
            {
                if (!SlotOk(slot)) return new Result { Status = Status.IO };
                byte[] b = Load(Path.Combine(dir, slot));
                if (b == null) return new Result { Status = Status.Missing };
                byte[] id = SlotId(slot);
                var s = Status.Ok;
                int n = b.Length;
                if (n < 76 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'S' || b[4] != 1 || Get32(b, 40) != (uint)(n - 76)) s = Status.Tampered;
                if (s == Status.Ok)
                {
                    byte[] t = Hmac(kmac, Slice(b, 0, n - 32));
                    if (!Eq(t, 0, b, n - 32, 32) || !Eq(id, 0, b, 8, 8)) s = Status.Tampered;
                }
                ulong counter = s == Status.Ok ? Get64(b, 16) : 0;
                if (s == Status.Ok)
                {
                    var L = new Ledger();
                    var lc = LedgerCheck(L);
                    string key = Hex(id);
                    ulong have;
                    bool known = L.Cnt.TryGetValue(key, out have);
                    if (lc != Status.Ok) s = lc;
                    else if (known && counter < have) s = Status.Rollback;
                    else if (counters != null && counter < counters.Min(slot)) s = Status.Rollback;
                    else if ((!known && L.Cnt.Count < MaxSlots) || (known && counter > have))
                    {
                        bool bad;
                        L.Cnt[key] = counter;
                        L.Gen = Math.Max(L.Gen, MirrorLoad(out bad)) + 1;
                        if (LedgerSave(L)) MirrorSave(L.Gen);
                    }
                }
                byte[] data = null;
                if (s == Status.Ok)
                {
                    data = Slice(b, 44, n - 76);
                    Xor(Slice(b, 24, 16), data, 0, data.Length);
                }
                if (s != Status.Ok && OnViolation != null) OnViolation(slot, s);
                return new Result { Status = s, Data = data };
            }
        }

        // ── 台账 / 镜像 ─────────────────────────────────
        sealed class Ledger
        {
            public ulong Gen;
            public readonly Dictionary<string, ulong> Cnt = new Dictionary<string, ulong>();
            public readonly List<string> Order = new List<string>();
        }

        int LedgerLoad(Ledger L)
        {
            byte[] b = Load(Path.Combine(dir, ".slbsave.ledger"));
            if (b == null) return 0;
            int n = b.Length;
            if (n < 52 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'L' || b[4] != 1) return -1;
            uint cnt = Get32(b, 16);
            if (cnt > MaxSlots || n != 20 + cnt * 16 + 32) return -1;
            if (!Eq(Hmac(kmac, Cat(U("ledger"), Slice(b, 0, n - 32))), 0, b, n - 32, 32)) return -1;
            L.Gen = Get64(b, 8);
            for (int i = 0; i < cnt; i++)
            {
                string k = Hex(Slice(b, 20 + i * 16, 8));
                L.Cnt[k] = Get64(b, 28 + i * 16);
                L.Order.Add(k);
            }
            return 1;
        }

        bool LedgerSave(Ledger L)
        {
            foreach (var k in L.Cnt.Keys) if (!L.Order.Contains(k)) L.Order.Add(k);
            int cnt = L.Order.Count;
            var b = new byte[20 + cnt * 16 + 32];
            b[0] = (byte)'S'; b[1] = (byte)'L'; b[2] = (byte)'B'; b[3] = (byte)'L'; b[4] = 1;
            Put64(b, 8, L.Gen);
            Put32(b, 16, (uint)cnt);
            for (int i = 0; i < cnt; i++)
            {
                Buffer.BlockCopy(Unhex(L.Order[i]), 0, b, 20 + i * 16, 8);
                Put64(b, 28 + i * 16, L.Cnt[L.Order[i]]);
            }
            Buffer.BlockCopy(Hmac(kmac, Cat(U("ledger"), Slice(b, 0, b.Length - 32))), 0, b, b.Length - 32, 32);
            return StoreFile(Path.Combine(dir, ".slbsave.ledger"), b);
        }

        ulong MirrorLoad(out bool bad)
        {
            bad = false;
            byte[] b = null;
#if UNITY_5_3_OR_NEWER
            if (usePrefs)
            {
                string v = UnityEngine.PlayerPrefs.GetString("slbsave.m", "");
                if (v.Length > 0) { try { b = Unhex(v); } catch (Exception) { bad = true; return 0; } }
            }
            else
#endif
            if (mirrorFile != null) b = Load(mirrorFile);
            if (b == null) return 0;
            if (b.Length != 44 || b[0] != 'S' || b[1] != 'L' || b[2] != 'B' || b[3] != 'M') { bad = true; return 0; }
            if (!Eq(Hmac(kmac, Cat(U("mirror"), Slice(b, 4, 8))), 0, b, 12, 32)) { bad = true; return 0; }
            return Get64(b, 4);
        }

        void MirrorSave(ulong gen)
        {
            var b = new byte[44];
            b[0] = (byte)'S'; b[1] = (byte)'L'; b[2] = (byte)'B'; b[3] = (byte)'M';
            Put64(b, 4, gen);
            Buffer.BlockCopy(Hmac(kmac, Cat(U("mirror"), Slice(b, 4, 8))), 0, b, 12, 32);
#if UNITY_5_3_OR_NEWER
            if (usePrefs) { UnityEngine.PlayerPrefs.SetString("slbsave.m", Hex(b)); UnityEngine.PlayerPrefs.Save(); return; }
#endif
            if (mirrorFile != null) StoreFile(mirrorFile, b);
        }

        Status LedgerCheck(Ledger L)
        {
            int r = LedgerLoad(L);
            bool bad;
            ulong mg = MirrorLoad(out bad);
            if (r < 0 || bad) return Status.LedgerTampered;
            if (r == 0) return mg > 0 ? Status.LedgerTampered : Status.Ok;
            if (L.Gen < mg) return Status.Rollback;
            return Status.Ok;
        }

        // ── 工具 ────────────────────────────────────────
        byte[] SlotId(string slot) { return Slice(Hmac(kmac, Cat(U("slot|"), U(slot))), 0, 8); }

        void Xor(byte[] nonce, byte[] buf, int off, int len)
        {
            var blk = new byte[20];
            Buffer.BlockCopy(nonce, 0, blk, 0, 16);
            using (var h = new HMACSHA256(kenc))
            {
                for (int i = 0; i < len; i += 32)
                {
                    Put32(blk, 16, (uint)(i / 32));
                    byte[] ks = h.ComputeHash(blk);
                    for (int k = 0; k < 32 && i + k < len; k++) buf[off + i + k] ^= ks[k];
                }
            }
        }

        static bool SlotOk(string s)
        {
            return !string.IsNullOrEmpty(s) && s.Length <= 200 && s[0] != '.' && s.IndexOf('/') < 0 && s.IndexOf('\\') < 0 && s.IndexOf(':') < 0;
        }
        static byte[] U(string s) { return Encoding.UTF8.GetBytes(s); }
        static byte[] Hmac(byte[] key, byte[] data) { using (var h = new HMACSHA256(key)) return h.ComputeHash(data); }
        static byte[] Cat(byte[] a, byte[] b) { var r = new byte[a.Length + b.Length]; Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length); return r; }
        static byte[] Slice(byte[] a, int o, int n) { var r = new byte[n]; Buffer.BlockCopy(a, o, r, 0, n); return r; }
        static bool Eq(byte[] a, int ao, byte[] b, int bo, int n) { int d = 0; for (int i = 0; i < n; i++) d |= a[ao + i] ^ b[bo + i]; return d == 0; }
        static byte[] Load(string p)
        {
            try
            {
                if (!File.Exists(p)) return null;
                var fi = new FileInfo(p);
                if (fi.Length > (64L << 20)) return null;
                return File.ReadAllBytes(p);
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }
        /// <summary>原子写：临时文件 → 刷盘 → 替换</summary>
        static bool StoreFile(string p, byte[] b)
        {
            string tmp = p + ".tmp";
            try
            {
                using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    f.Write(b, 0, b.Length);
                    f.Flush(true);
                }
                // 已有文件：File.Replace 原子替换（.NET Standard 2.0 的 File.Move 不能覆盖）；不支持时退回先删后移
                if (File.Exists(p))
                {
                    try { File.Replace(tmp, p, null); return true; }
                    catch (PlatformNotSupportedException) { }
                    catch (IOException) { }
                    File.Delete(p);
                }
                File.Move(tmp, p);
                return true;
            }
            catch (IOException) { try { File.Delete(tmp); } catch (Exception) { } return false; }
            catch (UnauthorizedAccessException) { return false; }
        }
        static void Put64(byte[] b, int o, ulong v) { for (int i = 0; i < 8; i++) b[o + i] = (byte)(v >> (8 * i)); }
        static ulong Get64(byte[] b, int o) { ulong v = 0; for (int i = 7; i >= 0; i--) v = v << 8 | b[o + i]; return v; }
        static void Put32(byte[] b, int o, uint v) { for (int i = 0; i < 4; i++) b[o + i] = (byte)(v >> (8 * i)); }
        static uint Get32(byte[] b, int o) { return (uint)(b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24); }
        static string Hex(byte[] b) { var s = new StringBuilder(b.Length * 2); foreach (var x in b) s.Append(x.ToString("x2")); return s.ToString(); }
        static byte[] Unhex(string s) { var b = new byte[s.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return b; }
    }
}
