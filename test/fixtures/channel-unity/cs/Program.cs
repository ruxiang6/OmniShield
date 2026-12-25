// 通信加密组件（Unity / C#）测试程序：Program <服务端公钥Base64> <服务器地址> <明文>，流程同 ChannelTest.java
using System;
using System.Diagnostics;
using System.Net.Http;
using System.Text;
static class Program
{
    static readonly HttpClient Http = new HttpClient();
    static string Post(string url, string body)
    {
        var r = Http.PostAsync(url, new StringContent(body, Encoding.UTF8, "application/json")).Result;
        return r.Content.ReadAsStringAsync().Result;
    }
    static int Main(string[] a)
    {
        var ch = new SlbChannel.Client(a[0]);
        var sw = Stopwatch.StartNew();
        var s = ch.Seal("/api/pay", a[2]);
        Console.WriteLine("SEAL-MS " + sw.ElapsedMilliseconds);
        Console.WriteLine("REPLY " + ch.Open(s, Post(a[1] + "/api/pay", s.Envelope)));
        Console.WriteLine("SPARE " + ch.Seal("/api/pay", a[2]).Envelope);
        var s2 = ch.Seal("/api/tamper", a[2]);
        try { ch.Open(s2, Post(a[1] + "/api/tamper", s2.Envelope)); Console.WriteLine("TAMPER-ACCEPTED"); }
        catch (System.Security.SecurityException) { Console.WriteLine("TAMPER-REJECTED"); }
        // 10 次加密的平均耗时（两次 P-256 标量乘 + HKDF + GCM）
        sw.Restart();
        for (int i = 0; i < 10; i++) ch.Seal("/api/pay", a[2]);
        Console.WriteLine("AVG-MS " + (sw.ElapsedMilliseconds / 10.0).ToString("0.0"));
        foreach (var bad in new[] { "AAAA", a[0].Substring(0, a[0].Length - 8) + "AAAAAAA=" })
        {
            try { new SlbChannel.Client(bad); Console.WriteLine("BADKEY-ACCEPTED"); }
            catch (ArgumentException) { Console.WriteLine("BADKEY-REJECTED"); }
        }
        return 0;
    }
}
