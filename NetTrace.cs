// Helpers for Scan-Connections.ps1 (compiled on the fly by Add-Type; C# 5 syntax only).
//   PsNet.TcpPoller   - samples the Windows TCP table several times a second (no admin needed)
//   PsNet.TraceReader - reads a kernel network trace: every TCP/UDP event, per process (admin capture)
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml;

namespace PsNet
{
    public class Flow
    {
        public string Protocol = "", Direction = "", RemoteAddress = "", State = "", Source = "";
        public int Pid, RemotePort, LocalPort;
        public int Connections;              // separate connections merged into this row
        public long BytesSent, BytesReceived;
        public DateTime FirstSeen, LastSeen;
        public List<DateTime> Bursts = new List<DateTime>();   // send times at least 1 s apart

        public static string Key(string proto, int pid, string ip, int rport, int lport, string dir)
        {
            // Inbound clients use a new remote port each time, so group those by the local port.
            return proto + "|" + pid + "|" + ip + "|" + (dir == "Inbound" ? "L" + lport : "R" + rport) + "|" + dir;
        }
    }

    public static class Addr
    {
        public static IPAddress Normalize(IPAddress a)
        {
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
                if (a.ScopeId != 0) return new IPAddress(a.GetAddressBytes());
            }
            return a;
        }
        public static string Text(IPAddress a) { return Normalize(a).ToString(); }
        public static bool IsUnspecified(string a) { return a == "0.0.0.0" || a == "::"; }
        public static bool IsGroup(string a)     // multicast or broadcast
        {
            IPAddress ip;
            if (!IPAddress.TryParse(a, out ip)) return false;
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 ? (b[0] >= 224 || b[3] == 255) : b[0] == 0xff;
        }
        public static bool IsLoopback(string a)
        {
            IPAddress ip;
            return IPAddress.TryParse(a, out ip) && IPAddress.IsLoopback(ip);
        }
    }

    // ------------------------------------------------------------------ fast TCP polling
    public class TcpPoller
    {
        [DllImport("iphlpapi.dll")]
        static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int cls, int reserved);

        static readonly string[] States = { "", "Closed", "Listen", "SynSent", "SynReceived", "Established",
            "FinWait1", "FinWait2", "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTcb" };

        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

        // Works for most system processes too, and for processes that exit moments later.
        public static string ImagePath(int pid)
        {
            if (pid <= 4) return "";
            IntPtr h = OpenProcess(0x1000, false, pid);          // PROCESS_QUERY_LIMITED_INFORMATION
            if (h == IntPtr.Zero) return "";
            try
            {
                int n = 1024;
                StringBuilder sb = new StringBuilder(n);
                return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : "";
            }
            finally { CloseHandle(h); }
        }

        readonly Dictionary<int, string> images = new Dictionary<int, string>();
        public Dictionary<int, string> GetImages() { lock (gate) { return new Dictionary<int, string>(images); } }

        class Row { public int Pid, State, LPort, RPort; public string L, R; }

        readonly Dictionary<string, Flow> flows = new Dictionary<string, Flow>();
        readonly Dictionary<string, string> tuples = new Dictionary<string, string>();  // socket -> flow key
        readonly Dictionary<int, int> listeners = new Dictionary<int, int>();            // port -> pid
        readonly HashSet<string> own;
        readonly object gate = new object();
        Thread thread;
        volatile bool stop;
        public int Samples;
        public string Error = "";

        public TcpPoller(string[] ownAddresses) { own = new HashSet<string>(ownAddresses); }

        public void Start(int intervalMs)
        {
            thread = new Thread(delegate()
            {
                while (!stop)
                {
                    try { Sample(); } catch (Exception e) { Error = e.Message; }
                    Thread.Sleep(intervalMs);
                }
            });
            thread.IsBackground = true;
            thread.Start();
        }
        public void Stop() { stop = true; if (thread != null) thread.Join(3000); }
        public int Count { get { lock (gate) return flows.Count; } }
        public Flow[] GetFlows() { lock (gate) { return new List<Flow>(flows.Values).ToArray(); } }
        public int[] GetListeningPorts() { lock (gate) { return new List<int>(listeners.Keys).ToArray(); } }

        static int Port(int raw) { return ((raw & 0xff) << 8) | ((raw >> 8) & 0xff); }

        static void ReadTable(int family, List<Row> rows)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                size += 8192;                                    // the table can grow between calls
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint rc = GetExtendedTcpTable(buf, ref size, false, family, 5, 0);
                    if (rc == 122) continue;                     // ERROR_INSUFFICIENT_BUFFER
                    if (rc != 0) throw new Exception("GetExtendedTcpTable failed with error " + rc);
                    int n = Marshal.ReadInt32(buf);
                    bool v6 = family == 23;
                    int rowSize = v6 ? 56 : 24;
                    for (int i = 0; i < n; i++)
                    {
                        IntPtr p = new IntPtr(buf.ToInt64() + 4 + (long)i * rowSize);
                        Row r = new Row();
                        if (v6)
                        {
                            byte[] l = new byte[16], m = new byte[16];
                            Marshal.Copy(p, l, 0, 16);
                            Marshal.Copy(new IntPtr(p.ToInt64() + 24), m, 0, 16);
                            r.L = Addr.Text(new IPAddress(l)); r.LPort = Port(Marshal.ReadInt32(p, 20));
                            r.R = Addr.Text(new IPAddress(m)); r.RPort = Port(Marshal.ReadInt32(p, 44));
                            r.State = Marshal.ReadInt32(p, 48); r.Pid = Marshal.ReadInt32(p, 52);
                        }
                        else
                        {
                            r.State = Marshal.ReadInt32(p, 0);
                            r.L = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(p, 4))).ToString();
                            r.LPort = Port(Marshal.ReadInt32(p, 8));
                            r.R = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(p, 12))).ToString();
                            r.RPort = Port(Marshal.ReadInt32(p, 16));
                            r.Pid = Marshal.ReadInt32(p, 20);
                        }
                        rows.Add(r);
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        void Sample()
        {
            List<Row> rows = new List<Row>();
            ReadTable(2, rows);
            ReadTable(23, rows);
            DateTime now = DateTime.Now;
            lock (gate)
            {
                Samples++;
                foreach (Row r in rows) if (r.State == 2) listeners[r.LPort] = r.Pid;
                foreach (Row r in rows)
                {
                    if (r.State < 3 || r.State > 11 || r.RPort == 0) continue;
                    if (Addr.IsLoopback(r.R) || Addr.IsUnspecified(r.R) || own.Contains(r.R)) continue;
                    string tuple = r.L + "|" + r.LPort + "|" + r.R + "|" + r.RPort;
                    string key;
                    Flow f;
                    if (tuples.TryGetValue(tuple, out key))
                    {
                        // Known socket; once it reaches TimeWait Windows no longer reports its owner.
                        f = flows[key]; f.LastSeen = now; f.State = States[r.State];
                        continue;
                    }
                    int lp;
                    bool inbound = listeners.TryGetValue(r.LPort, out lp);
                    int pid = (r.Pid == 0 && inbound) ? lp : r.Pid;
                    string dir = inbound ? "Inbound" : "Outbound";
                    if (pid > 4 && !images.ContainsKey(pid))
                    {
                        string img = ImagePath(pid);
                        if (img.Length > 0) images[pid] = img;
                    }
                    key = Flow.Key("TCP", pid, r.R, r.RPort, r.LPort, dir);
                    if (!flows.TryGetValue(key, out f))
                    {
                        f = new Flow { Protocol = "TCP", Direction = dir, Pid = pid, RemoteAddress = r.R, Source = "Poll",
                            RemotePort = r.RPort, LocalPort = r.LPort, FirstSeen = now };
                        flows[key] = f;
                    }
                    f.Connections++; f.LastSeen = now; f.State = States[r.State];
                    tuples[tuple] = key;
                }
            }
        }
    }

    // ------------------------------------------------------------------ kernel trace
    public class TraceReader
    {
        public readonly Dictionary<string, Flow> Flows = new Dictionary<string, Flow>();
        public readonly Dictionary<int, string> Processes = new Dictionary<int, string>();     // pid -> image path
        public readonly List<string[]> Dns = new List<string[]>();                             // pid, ip, names joined by |
        public long Events, NetworkEvents;

        readonly HashSet<string> own;
        readonly HashSet<int> listening;
        readonly Dictionary<string, string> sockets = new Dictionary<string, string>();        // socket -> direction
        bool calibrated, swapPorts, swapAddr;

        public TraceReader(string[] ownAddresses, int[] listeningPorts)
        {
            own = new HashSet<string>(ownAddresses);
            listening = new HashSet<int>(listeningPorts);
        }

        static Dictionary<string, string> Named(EventRecord e)
        {
            Dictionary<string, string> d = new Dictionary<string, string>();
            XmlDocument x = new XmlDocument();
            x.LoadXml(e.ToXml());
            foreach (XmlNode n in x.GetElementsByTagName("Data"))
                if (n.Attributes["Name"] != null) d[n.Attributes["Name"].Value] = n.InnerText;
            return d;
        }

        public void Read(string path)
        {
            string ids = "EventID=1 or EventID=10 or EventID=11 or EventID=12 or EventID=15 or EventID=26 or EventID=27 or " +
                         "EventID=28 or EventID=31 or EventID=42 or EventID=43 or EventID=58 or EventID=59 or EventID=3008";
            EventLogQuery q = new EventLogQuery(path, PathType.FilePath, "*[System[(" + ids + ")]]");
            using (EventLogReader reader = new EventLogReader(q))
            {
                reader.BatchSize = 512;
                EventRecord e;
                while ((e = reader.ReadEvent()) != null)
                {
                    using (e)
                    {
                        Events++;
                        string prov = e.ProviderName ?? "";
                        if (prov == "Microsoft-Windows-Kernel-Network") Network(e);
                        else if (prov == "Microsoft-Windows-DNS-Client" && e.Id == 3008)
                        {
                            Dictionary<string, string> d = Named(e);
                            string name, res;
                            if (d.TryGetValue("QueryName", out name) && d.TryGetValue("QueryResults", out res))
                                AddDns(e.ProcessId ?? 0, name, res);
                        }
                        else if (prov == "Microsoft-Windows-Kernel-Process" && e.Id == 1)
                        {
                            Dictionary<string, string> d = Named(e);
                            string pid, img; int id;
                            if (d.TryGetValue("ProcessID", out pid) && d.TryGetValue("ImageName", out img) && int.TryParse(pid, out id))
                                Processes[id] = ToDosPath(img);
                        }
                    }
                }
            }
        }

        static IPAddress RawAddress(object v, bool swap)
        {
            byte[] b = v as byte[];
            if (b == null)
            {
                b = BitConverter.GetBytes(Convert.ToUInt32(v));
                if (swap) Array.Reverse(b);
            }
            return new IPAddress(b);
        }
        static int RawPort(object v, bool swap)
        {
            int p = Convert.ToInt32(v) & 0xffff;
            return swap ? ((p & 0xff) << 8) | (p >> 8) : p;
        }

        void Network(EventRecord e)
        {
            IList<EventProperty> p = e.Properties;
            if (p.Count < 6) return;
            bool v6 = e.Id == 26 || e.Id == 27 || e.Id == 28 || e.Id == 31 || e.Id >= 58;
            if (!calibrated && !v6)
            {
                // Raw ports/addresses are in network byte order on some builds; compare with the rendered event.
                Dictionary<string, string> d = Named(e);
                int sp, dp; IPAddress da;
                if (int.TryParse(d["sport"], out sp) && int.TryParse(d["dport"], out dp) && IPAddress.TryParse(d["daddr"], out da)
                    && da.AddressFamily == AddressFamily.InterNetwork)
                {
                    swapPorts = !(RawPort(p[5].Value, false) == sp && RawPort(p[4].Value, false) == dp);
                    swapAddr = !RawAddress(p[2].Value, false).Equals(da);
                    calibrated = true;
                }
            }
            string daddr, saddr; int dport, sport;
            if (calibrated)
            {
                daddr = Addr.Text(RawAddress(p[2].Value, swapAddr)); saddr = Addr.Text(RawAddress(p[3].Value, swapAddr));
                dport = RawPort(p[4].Value, swapPorts); sport = RawPort(p[5].Value, swapPorts);
            }
            else   // only until the first IPv4 event has been seen
            {
                Dictionary<string, string> d = Named(e);
                IPAddress a, b;
                if (!IPAddress.TryParse(d["daddr"], out a) || !IPAddress.TryParse(d["saddr"], out b)) return;
                daddr = Addr.Text(a); saddr = Addr.Text(b);
                dport = int.Parse(d["dport"]); sport = int.Parse(d["sport"]);
            }
            string kind;
            switch (e.Id)
            {
                case 10: case 26: case 42: case 58: kind = "send"; break;
                case 11: case 27: case 43: case 59: kind = "recv"; break;
                case 12: case 28: kind = "connect"; break;
                default: kind = "accept"; break;
            }
            NetworkEvents++;
            Add(kind, e.Id >= 42 ? "UDP" : "TCP", Convert.ToInt32(p[0].Value), Convert.ToInt64(p[1].Value),
                saddr, sport, daddr, dport, e.TimeCreated ?? DateTime.Now);
        }

        bool IsOwn(string a) { return own.Contains(a) || Addr.IsUnspecified(a); }

        // Separate from the event parsing so it can be tested with made-up events.
        public void Add(string kind, string proto, int pid, long size, string saddr, int sport, string daddr, int dport, DateTime t)
        {
            if (Addr.IsLoopback(daddr) || Addr.IsLoopback(saddr)) return;
            if (IsOwn(saddr) && IsOwn(daddr)) return;                   // this PC talking to itself

            // Work out which end is this PC instead of trusting source/destination order.
            bool localIsSource = true;
            if (IsOwn(daddr) && !IsOwn(saddr)) localIsSource = false;
            else if (!IsOwn(saddr) && Addr.IsGroup(daddr) && kind == "recv") localIsSource = false;
            string remote = localIsSource ? daddr : saddr;
            int rport = localIsSource ? dport : sport, lport = localIsSource ? sport : dport;

            string sock = proto + "|" + pid + "|" + lport + "|" + remote + "|" + rport;
            string dir;
            bool isNew = false;
            if (kind == "connect" || kind == "accept")
            {
                dir = kind == "accept" ? "Inbound" : "Outbound";
                isNew = true;
                sockets[sock] = dir;
            }
            else if (!sockets.TryGetValue(sock, out dir))
            {
                if (proto == "TCP") dir = listening.Contains(lport) ? "Inbound" : "Outbound";   // open before the scan began
                else if (kind == "send") dir = "Outbound";
                // UDP has no connection setup: the first packet coming from the other side means they started it.
                // A packet from a server port to a temporary local port is a late reply, not a new contact.
                else dir = (lport >= 49152 && rport < 1024) ? "Outbound" : "Inbound";
                sockets[sock] = dir;
                isNew = true;
            }
            string key = Flow.Key(proto, pid, remote, rport, lport, dir);
            Flow f;
            if (!Flows.TryGetValue(key, out f))
            {
                f = new Flow { Protocol = proto, Direction = dir, Pid = pid, RemoteAddress = remote, RemotePort = rport,
                    LocalPort = lport, FirstSeen = t, State = "Traced", Source = "Trace" };
                Flows[key] = f;
            }
            if (isNew) f.Connections++;
            if (t > f.LastSeen) f.LastSeen = t;
            if (kind == "send")
            {
                f.BytesSent += size;
                if (f.Bursts.Count == 0 || (t - f.Bursts[f.Bursts.Count - 1]).TotalSeconds >= 1) f.Bursts.Add(t);
            }
            else if (kind == "recv") f.BytesReceived += size;
        }

        // QueryResults looks like "type:  5 alias.example.net;type:  5 cdn.example.net;1.2.3.4;::ffff:1.2.3.5;"
        public void AddDns(int pid, string query, string results)
        {
            List<string> names = new List<string>();
            names.Add(query.TrimEnd('.').ToLowerInvariant());
            List<string> ips = new List<string>();
            foreach (string part in results.Split(';'))
            {
                string s = part.Trim();
                if (s.Length == 0) continue;
                Match m = Regex.Match(s, @"^type:\s*(\d+)\s+(\S+)");
                IPAddress ip;
                if (m.Success) { if (m.Groups[1].Value == "5") names.Add(m.Groups[2].Value.TrimEnd('.').ToLowerInvariant()); }
                else if (IPAddress.TryParse(s, out ip)) ips.Add(Addr.Text(ip));
            }
            foreach (string ip in ips) Dns.Add(new string[] { pid.ToString(), ip, string.Join("|", names.ToArray()) });
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern uint QueryDosDevice(string name, StringBuilder target, int max);

        static string ToDosPath(string p)
        {
            foreach (string d in Environment.GetLogicalDrives())
            {
                StringBuilder sb = new StringBuilder(512);
                string drive = d.TrimEnd('\\');
                if (QueryDosDevice(drive, sb, 512) != 0 && p.StartsWith(sb + "\\", StringComparison.OrdinalIgnoreCase))
                    return drive + p.Substring(sb.Length);
            }
            return p;
        }
    }
}
