// SLB-Shield 通信加密组件（Unity / C#）：请求 / 响应报文加密，配套服务端 server/channel.mjs，与鸿蒙 / 安卓 / iOS 的 SlbChannel 同一协议。
//   每次请求：一次性 ECC P-256 密钥对与服务端公钥做 ECDH → HKDF-SHA256（盐 = 随机数）派生请求 / 响应密钥 → AES-256-GCM；
//   附加数据（AAD）绑定时间戳、随机数与接口路径：报文被篡改、挪到别的接口、超时或重放都会被服务端拒绝。
//   C# 7.3、只用 .NET Standard 2.0 的 API（Unity 2018.3+，Mono / IL2CPP 都可用）：Unity 的运行时里系统 ECDH 不可靠，
//   P-256 点运算用 System.Numerics.BigInteger 实现，AES-GCM 在 System.Security.Cryptography.Aes 的分组运算上实现。
//   说明：BigInteger 运算不是恒定时间；每个请求的密钥对都是一次性的，单次计时信息不足以还原服务端私钥。
// 用法：
//   var ch = new SlbChannel.Client(SlbChannelKey.ServerKey);
//   var s = ch.Seal("/api/pay", json);       // s.Envelope 作为请求体发送（Content-Type: application/json）
//   string reply = ch.Open(s, responseBody);  // 解开服务端的加密响应；被篡改时抛出 System.Security.SecurityException
using System;
using System.Globalization;
using System.Numerics;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace SlbChannel
{
    public sealed class Sealed
    {
        public readonly string Envelope;
        internal readonly byte[] RespKey;
        internal Sealed(string e, byte[] k) { Envelope = e; RespKey = k; }
    }

    public sealed class Client
    {
        // P-256 公钥 SPKI DER 的固定前缀（后接 65 字节未压缩点 04‖X‖Y）
        static readonly byte[] SpkiPrefix = { 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
        readonly BigInteger sx, sy;

        /// <param name="serverKeyBase64">服务端公钥（SPKI DER 的 Base64，shield kit 生成）</param>
        public Client(string serverKeyBase64)
        {
            byte[] der;
            try { der = Convert.FromBase64String(serverKeyBase64); } catch (FormatException) { throw new ArgumentException("服务端公钥无效"); }
            if (der.Length != 91) throw new ArgumentException("服务端公钥无效");
            for (int i = 0; i < 26; i++) if (der[i] != SpkiPrefix[i]) throw new ArgumentException("服务端公钥无效");
            if (der[26] != 4) throw new ArgumentException("服务端公钥无效");
            sx = P256.FromBytes(der, 27, 32);
            sy = P256.FromBytes(der, 59, 32);
            if (!P256.OnCurve(sx, sy)) throw new ArgumentException("服务端公钥不在 P-256 曲线上");
        }

        public Sealed Seal(string path, string plaintext) { return Seal(path, plaintext, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()); }

        internal Sealed Seal(string path, string plaintext, long t)
        {
            BigInteger d = P256.RandomScalar();
            BigInteger px, py;
            P256.Mul(d, P256.Gx, P256.Gy, out px, out py);
            BigInteger zx, zy;
            P256.Mul(d, sx, sy, out zx, out zy);
            byte[] shared = P256.ToBytes(zx);
            var nonce = Rand(16);
            var iv = Rand(12);
            byte[] reqKey = Hkdf(shared, nonce, "slb-channel/v1 request");
            byte[] respKey = Hkdf(shared, nonce, "slb-channel/v1 response");
            Array.Clear(shared, 0, shared.Length);
            string n = Hex(nonce);
            byte[] ct = Gcm.Encrypt(reqKey, iv, Utf8("slb-channel/v1|" + t.ToString(CultureInfo.InvariantCulture) + "|" + n + "|" + path), Utf8(plaintext));
            Array.Clear(reqKey, 0, reqKey.Length);
            var spki = new byte[91];
            Buffer.BlockCopy(SpkiPrefix, 0, spki, 0, 26);
            spki[26] = 4;
            Buffer.BlockCopy(P256.ToBytes(px), 0, spki, 27, 32);
            Buffer.BlockCopy(P256.ToBytes(py), 0, spki, 59, 32);
            string env = "{\"v\":1,\"k\":\"" + Convert.ToBase64String(spki) + "\",\"t\":" + t.ToString(CultureInfo.InvariantCulture) + ",\"n\":\"" + n + "\",\"p\":" + JStr(path)
                + ",\"i\":\"" + Convert.ToBase64String(iv) + "\",\"c\":\"" + Convert.ToBase64String(ct) + "\"}";
            return new Sealed(env, respKey);
        }

        /// <summary>解开服务端响应 {"i":"…","c":"…"}；被篡改 / 密钥不符时抛出 SecurityException</summary>
        public string Open(Sealed s, string response)
        {
            string iv = Field(response, "i"), ct = Field(response, "c");
            if (iv == null || ct == null) throw new SecurityException("响应不是加密信封");
            byte[] ivb, ctb;
            try { ivb = Convert.FromBase64String(iv); ctb = Convert.FromBase64String(ct); } catch (FormatException) { throw new SecurityException("响应不是加密信封"); }
            if (ivb.Length != 12) throw new SecurityException("响应不是加密信封");
            byte[] pt = Gcm.Decrypt(s.RespKey, ivb, Utf8("slb-channel/v1|response"), ctb);
            if (pt == null) throw new SecurityException("响应被篡改或密钥不符");
            return Encoding.UTF8.GetString(pt);
        }

        // ── 工具 ────────────────────────────────────────
        static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s); }
        static byte[] Rand(int n) { var b = new byte[n]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
        static string Hex(byte[] b) { var s = new StringBuilder(b.Length * 2); foreach (var x in b) s.Append(x.ToString("x2")); return s.ToString(); }
        static byte[] Hkdf(byte[] ikm, byte[] salt, string info)
        {
            byte[] prk;
            using (var h = new HMACSHA256(salt)) prk = h.ComputeHash(ikm);
            var inf = Utf8(info);
            var t = new byte[inf.Length + 1];
            Buffer.BlockCopy(inf, 0, t, 0, inf.Length);
            t[inf.Length] = 1;
            using (var h = new HMACSHA256(prk)) return h.ComputeHash(t);
        }
        static string JStr(string s)
        {
            var b = new StringBuilder("\"");
            foreach (char ch in s)
            {
                if (ch == '"' || ch == '\\') b.Append('\\').Append(ch);
                else if (ch < 0x20) b.Append("\\u").Append(((int)ch).ToString("x4"));
                else b.Append(ch);
            }
            return b.Append('"').ToString();
        }
        /// <summary>从扁平 JSON 里取字符串字段（响应只有 i / c 两个 Base64 字段）</summary>
        static string Field(string json, string k)
        {
            if (json == null) return null;
            int a = json.IndexOf("\"" + k + "\"", StringComparison.Ordinal);
            if (a < 0) return null;
            int colon = json.IndexOf(':', a);
            if (colon < 0) return null;
            a = json.IndexOf('"', colon + 1);
            int b = a < 0 ? -1 : json.IndexOf('"', a + 1);
            return a < 0 || b < 0 ? null : json.Substring(a + 1, b - a - 1);
        }
    }

    /// <summary>NIST P-256（secp256r1）：雅可比坐标点运算</summary>
    static class P256
    {
        internal static readonly BigInteger P = H("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
        internal static readonly BigInteger N = H("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
        internal static readonly BigInteger B = H("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
        internal static readonly BigInteger Gx = H("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
        internal static readonly BigInteger Gy = H("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");

        static BigInteger H(string hex) { return BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture); }
        static BigInteger M(BigInteger x) { x %= P; return x.Sign < 0 ? x + P : x; }

        internal static BigInteger FromBytes(byte[] b, int off, int len)
        {
            var r = new byte[len + 1]; // 小端 + 补 0（非负）
            for (int i = 0; i < len; i++) r[i] = b[off + len - 1 - i];
            return new BigInteger(r);
        }
        internal static byte[] ToBytes(BigInteger v)
        {
            byte[] le = v.ToByteArray();
            var r = new byte[32];
            for (int i = 0; i < 32 && i < le.Length; i++) r[31 - i] = le[i];
            return r;
        }
        internal static bool OnCurve(BigInteger x, BigInteger y)
        {
            if (x.Sign < 0 || y.Sign < 0 || x >= P || y >= P) return false;
            return M(y * y) == M(x * x * x - 3 * x + B);
        }
        internal static BigInteger RandomScalar()
        {
            var b = new byte[40];
            using (var r = RandomNumberGenerator.Create()) r.GetBytes(b);
            b[39] = 0; // 非负
            return new BigInteger(b) % (N - 1) + 1;
        }

        // 雅可比坐标 (X, Y, Z)，Z = 0 表示无穷远点
        static void Dbl(ref BigInteger x, ref BigInteger y, ref BigInteger z)
        {
            if (z.IsZero || y.IsZero) { z = BigInteger.Zero; return; }
            BigInteger delta = M(z * z), gamma = M(y * y), beta = M(x * gamma);
            BigInteger alpha = M(3 * (x - delta) * (x + delta));
            BigInteger x3 = M(alpha * alpha - 8 * beta);
            BigInteger z3 = M((y + z) * (y + z) - gamma - delta);
            BigInteger y3 = M(alpha * (4 * beta - x3) - 8 * gamma * gamma);
            x = x3; y = y3; z = z3;
        }
        static void Add(ref BigInteger x1, ref BigInteger y1, ref BigInteger z1, BigInteger x2, BigInteger y2, BigInteger z2)
        {
            if (z2.IsZero) return;
            if (z1.IsZero) { x1 = x2; y1 = y2; z1 = z2; return; }
            BigInteger z1s = M(z1 * z1), z2s = M(z2 * z2);
            BigInteger u1 = M(x1 * z2s), u2 = M(x2 * z1s);
            BigInteger s1 = M(y1 * z2s * z2), s2 = M(y2 * z1s * z1);
            if (u1 == u2)
            {
                if (s1 != s2) { z1 = BigInteger.Zero; return; }
                Dbl(ref x1, ref y1, ref z1);
                return;
            }
            BigInteger h = M(u2 - u1), r = M(s2 - s1), hh = M(h * h), hhh = M(hh * h);
            BigInteger x3 = M(r * r - hhh - 2 * u1 * hh);
            BigInteger y3 = M(r * (u1 * hh - x3) - s1 * hhh);
            BigInteger z3 = M(h * z1 * z2);
            x1 = x3; y1 = y3; z1 = z3;
        }
        /// <summary>k·(x, y)，结果转回仿射坐标</summary>
        internal static void Mul(BigInteger k, BigInteger x, BigInteger y, out BigInteger rx, out BigInteger ry)
        {
            BigInteger X = BigInteger.Zero, Y = BigInteger.One, Z = BigInteger.Zero;
            byte[] kb = k.ToByteArray();
            for (int i = kb.Length * 8 - 1; i >= 0; i--)
            {
                Dbl(ref X, ref Y, ref Z);
                if (((kb[i >> 3] >> (i & 7)) & 1) != 0) Add(ref X, ref Y, ref Z, x, y, BigInteger.One);
            }
            if (Z.IsZero) throw new CryptographicException("ECDH 结果为无穷远点");
            BigInteger zi = BigInteger.ModPow(Z, P - 2, P), zi2 = M(zi * zi);
            rx = M(X * zi2);
            ry = M(Y * zi2 * zi);
        }
    }

    /// <summary>AES-256-GCM（96 位 IV、128 位标签）：分组加密用 Aes（ECB），GHASH 自行实现</summary>
    static class Gcm
    {
        static void GfMul(byte[] x, byte[] h)
        {
            var z = new byte[16];
            var v = (byte[])h.Clone();
            for (int i = 0; i < 128; i++)
            {
                if ((x[i >> 3] & (0x80 >> (i & 7))) != 0) for (int k = 0; k < 16; k++) z[k] ^= v[k];
                bool lsb = (v[15] & 1) != 0;
                for (int k = 15; k > 0; k--) v[k] = (byte)((v[k] >> 1) | (v[k - 1] << 7));
                v[0] >>= 1;
                if (lsb) v[0] ^= 0xe1;
            }
            Buffer.BlockCopy(z, 0, x, 0, 16);
        }
        static void Ghash(byte[] x, byte[] h, byte[] d, int n)
        {
            for (int i = 0; i < n; i += 16)
            {
                for (int k = 0; k < 16 && i + k < n; k++) x[k] ^= d[i + k];
                GfMul(x, h);
            }
        }
        static byte[] Run(bool enc, byte[] key, byte[] iv, byte[] aad, byte[] input, out byte[] tag)
        {
            int n = enc ? input.Length : input.Length - 16;
            var body = new byte[n];
            var x = new byte[16];
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var e = aes.CreateEncryptor())
                {
                    var h = new byte[16];
                    e.TransformBlock(new byte[16], 0, 16, h, 0);
                    var j0 = new byte[16];
                    Buffer.BlockCopy(iv, 0, j0, 0, 12);
                    j0[15] = 1;
                    var ek0 = new byte[16];
                    e.TransformBlock(j0, 0, 16, ek0, 0);
                    var ctr = (byte[])j0.Clone();
                    var ks = new byte[16];
                    for (int i = 0; i < n; i += 16)
                    {
                        for (int k = 15; k >= 12; k--) if (++ctr[k] != 0) break; // inc32
                        e.TransformBlock(ctr, 0, 16, ks, 0);
                        for (int k = 0; k < 16 && i + k < n; k++) body[i + k] = (byte)(input[i + k] ^ ks[k]);
                    }
                    byte[] ct = enc ? body : input;
                    Ghash(x, h, aad, aad.Length);
                    Ghash(x, h, ct, n);
                    var lens = new byte[16];
                    ulong al = (ulong)aad.Length * 8, cl = (ulong)n * 8;
                    for (int k = 0; k < 8; k++) { lens[k] = (byte)(al >> (56 - 8 * k)); lens[8 + k] = (byte)(cl >> (56 - 8 * k)); }
                    Ghash(x, h, lens, 16);
                    for (int k = 0; k < 16; k++) x[k] ^= ek0[k];
                }
            }
            tag = x;
            return body;
        }
        internal static byte[] Encrypt(byte[] key, byte[] iv, byte[] aad, byte[] pt)
        {
            byte[] tag;
            var body = Run(true, key, iv, aad, pt, out tag);
            var r = new byte[body.Length + 16];
            Buffer.BlockCopy(body, 0, r, 0, body.Length);
            Buffer.BlockCopy(tag, 0, r, body.Length, 16);
            return r;
        }
        internal static byte[] Decrypt(byte[] key, byte[] iv, byte[] aad, byte[] ct)
        {
            if (ct.Length < 16) return null;
            byte[] tag;
            var body = Run(false, key, iv, aad, ct, out tag);
            int d = 0;
            for (int k = 0; k < 16; k++) d |= tag[k] ^ ct[ct.Length - 16 + k];
            return d == 0 ? body : null;
        }
    }
}
