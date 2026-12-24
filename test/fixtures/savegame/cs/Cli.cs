// 存档 SDK 测试用命令行（Unity / C# 版），参数与 cli.c 相同
using System;
using System.Text;
class MinSource : SlbSave.ICounterSource
{
    public ulong V;
    public ulong Min(string s) { return V; }
    public void Commit(string s, ulong c) { Console.WriteLine("COMMIT " + s + " " + c); }
}
static class Cli
{
    static byte[] Unhex(string s) { var b = new byte[s.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return b; }
    static string Name(SlbSave.Status s)
    {
        switch (s) { case SlbSave.Status.Ok: return "OK"; case SlbSave.Status.Missing: return "MISSING"; case SlbSave.Status.Tampered: return "TAMPERED"; case SlbSave.Status.Rollback: return "ROLLBACK"; case SlbSave.Status.LedgerTampered: return "LEDGER_TAMPERED"; default: return "IO"; }
    }
    static void Main(string[] a)
    {
        var st = new SlbSave.Store(a[0], Unhex(a[1]), a[2]);
        if (a[3] != "-") st.UseMirrorFile(a[3]);
        var m = Environment.GetEnvironmentVariable("SLB_MIN");
        if (m != null) st.SetCounterSource(new MinSource { V = ulong.Parse(m) });
        if (a[4] == "write") Console.WriteLine("STATUS " + Name(st.Write(a[5], a.Length > 6 ? Unhex(a[6]) : new byte[0])));
        else
        {
            var r = st.Read(a[5]);
            var h = new StringBuilder();
            if (r.Data != null) foreach (var x in r.Data) h.Append(x.ToString("x2"));
            Console.WriteLine("STATUS " + Name(r.Status) + " " + h);
        }
    }
}
