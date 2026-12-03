using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed class PCMaskedTray : ApplicationContext
{
    const string TunnelService = "WireGuardTunnel$PC-Masked";
    static readonly bool Russian = UserLanguage() == "ru";
    readonly string probeAddress = PCMaskedGuard.NetworkSettings()[3];
    readonly NotifyIcon icon = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    readonly ToolStripMenuItem status = new ToolStripMenuItem();
    readonly ToolStripMenuItem link = new ToolStripMenuItem();
    readonly ToolStripMenuItem traffic = new ToolStripMenuItem();
    readonly ToolStripMenuItem primary = new ToolStripMenuItem();
    readonly ToolStripMenuItem release = new ToolStripMenuItem(L("Снять блокировку", "Remove block"));
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    readonly Ping ping = new Ping();
    readonly Icon connected = AddDot(Color.ForestGreen);
    readonly Icon checking = AddDot(Color.DarkOrange);
    readonly Icon failed = AddDot(Color.Firebrick);
    Task<PingReply> probe;
    DateTime nextProbe;
    bool ignoreProbe;
    int lostProbes;
    long? latency;
    Process action;
    string command = "on";

    static string UserLanguage()
    {
        string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ui-language.txt");
        string choice = File.Exists(path) ? File.ReadAllText(path).Trim() : "";
        return choice == "ru" || choice == "en" ? choice : CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
    }

    static string L(string ru, string en) { return Russian ? ru : en; }

    PCMaskedTray()
    {
        status.Enabled = false;
        link.Enabled = false;
        traffic.Enabled = false;
        primary.Click += delegate { Engage(command); };
        release.Click += delegate { Engage("off"); };
        menu.Opening += delegate { Refresh(); };
        menu.Items.AddRange(new ToolStripItem[] { status, link, traffic, primary, release });
        icon.ContextMenuStrip = menu;
        icon.MouseClick += delegate(object sender, MouseEventArgs e) {
            if (e.Button == MouseButtons.Left) menu.Show(Cursor.Position);
        };
        timer.Interval = 1600;
        timer.Tick += delegate { Refresh(); };
        Refresh();
        icon.Visible = true;
        timer.Start();
    }

    static bool TunnelRunning()
    {
        using (var service = new ServiceController(TunnelService)) {
            try { return service.Status == ServiceControllerStatus.Running; }
            catch (InvalidOperationException) { return false; }
        }
    }

    static bool ProtectionActive()
    {
        try { return PCMaskedGuard.ReadProtectionState(); }
        catch (InvalidOperationException) { return File.Exists(PCMaskedGuard.ProtectedMarker); }
    }

    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr handle);

    static Icon AddDot(Color color)
    {
        using (var bitmap = new Bitmap(32, 32))
        using (var graphics = Graphics.FromImage(bitmap))
        using (var fill = new SolidBrush(color)) {
            graphics.DrawIcon(SystemIcons.Shield, new Rectangle(0, 0, 28, 28));
            graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            graphics.FillEllipse(Brushes.White, 16, 16, 16, 16);
            graphics.FillEllipse(fill, 18, 18, 12, 12);
            IntPtr handle = bitmap.GetHicon();
            try {
                using (var temporary = Icon.FromHandle(handle)) return (Icon)temporary.Clone();
            } finally { DestroyIcon(handle); }
        }
    }

    async Task<PingReply> Probe()
    {
        try { return await ping.SendPingAsync(probeAddress, 1400); }
        catch (PingException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    void RefreshProbe(bool active)
    {
        if (!active) {
            lostProbes = 0;
            latency = null;
            nextProbe = DateTime.MinValue;
            ignoreProbe = probe != null;
        }
        if (probe != null && probe.IsCompleted) {
            var reply = probe.Result;
            probe = null;
            if (!ignoreProbe) {
                bool answered = reply != null && reply.Status == IPStatus.Success;
                latency = answered ? (long?)reply.RoundtripTime : null;
                lostProbes = answered ? 0 : lostProbes + 1;
            }
            ignoreProbe = false;
        }
        if (active && probe == null && DateTime.UtcNow >= nextProbe) {
            nextProbe = DateTime.UtcNow.AddSeconds(6);
            probe = Probe();
        }
    }

    static string Bytes(long bytes)
    {
        string[] units = Russian
            ? new[] { "Б", "КиБ", "МиБ", "ГиБ", "ТиБ" }
            : new[] { "B", "KiB", "MiB", "GiB", "TiB" };
        double amount = bytes;
        int unit = 0;
        while (amount >= 1024 && unit < units.Length - 1) {
            amount /= 1024;
            unit++;
        }
        return amount.ToString(unit == 0 ? "0" : "0.#") + " " + units[unit];
    }

    void RefreshTraffic(bool tunnel)
    {
        traffic.Visible = false;
        if (!tunnel) return;
        try {
            var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(candidate => candidate.Name == "PC-Masked");
            if (adapter == null) return;
            var counters = adapter.GetIPStatistics();
            traffic.Text = "↓ " + Bytes(counters.BytesReceived) + "   ↑ " + Bytes(counters.BytesSent);
            traffic.Visible = true;
        } catch (NetworkInformationException) {
            // The adapter can disappear between enumeration and the statistics request.
        }
    }

    void Refresh()
    {
        if (action != null && action.HasExited) {
            action.Dispose();
            action = null;
        }
        bool busy = action != null;
        bool tunnel = TunnelRunning();
        bool protectedMode = ProtectionActive();
        bool watch = tunnel && protectedMode && !busy;
        RefreshProbe(watch);
        RefreshTraffic(tunnel);
        command = tunnel && protectedMode ? "off" : "on";
        status.Text = busy ? L("Переключение…", "Switching…") :
            protectedMode ? (tunnel ? L("PC-Masked · защита включена", "PC-Masked · protected") :
                L("Туннель отключён · интернет заблокирован", "Tunnel down · internet blocked")) :
            tunnel ? L("PC-Masked · защита выключена", "PC-Masked · unprotected") : L("PC-Masked отключён", "PC-Masked disconnected");
        primary.Text = tunnel && protectedMode ? L("Отключить PC-Masked", "Disconnect PC-Masked") :
            tunnel ? L("Включить защиту", "Enable protection") :
            protectedMode ? L("Восстановить PC-Masked", "Reconnect PC-Masked") : L("Подключить с защитой", "Connect with protection");
        primary.Enabled = !busy;
        release.Visible = protectedMode && !tunnel;
        release.Enabled = !busy;
        link.Visible = watch;
        link.Text = latency.HasValue ? L("VPS на связи · ", "VPS reachable · ") + latency.Value + L(" мс", " ms") :
            lostProbes >= 2 ? L("VPS не отвечает", "VPS unreachable") : L("Проверка связи с VPS…", "Checking VPS…");
        icon.Text = watch ? "PC-Masked · " + link.Text : status.Text;
        icon.Icon = !protectedMode ? SystemIcons.Information :
            !tunnel && !busy ? failed : latency.HasValue ? connected : lostProbes >= 2 ? failed : checking;
    }

    void Engage(string mode)
    {
        if (action != null) return;
        string guard = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "PCMaskedGuard.exe");
        try {
            action = Process.Start(new ProcessStartInfo(guard, mode) {
                Verb = "runas", UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden
            });
        } catch (Win32Exception error) {
            if (error.NativeErrorCode != 1223)
                MessageBox.Show(error.Message, "PC-Masked", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        Refresh();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) {
            timer.Dispose();
            ping.Dispose();
            icon.Visible = false;
            icon.Dispose();
            menu.Dispose();
            connected.Dispose();
            checking.Dispose();
            failed.Dispose();
            if (action != null) action.Dispose();
        }
        base.Dispose(disposing);
    }

    [STAThread]
    static void Main()
    {
        bool first;
        using (var instance = new Mutex(true, @"Local\PCMaskedTray", out first)) {
            if (!first) return;
            Application.EnableVisualStyles();
            using (var tray = new PCMaskedTray()) Application.Run(tray);
        }
    }
}
