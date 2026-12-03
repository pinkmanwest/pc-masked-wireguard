using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

internal static class PCMaskedGuard
{
    const string Tunnel = "PC-Masked";
    const string TunnelService = "WireGuardTunnel$PC-Masked";
    const uint AlreadyExists = 0x80320009, FilterMissing = 0x80320003, SublayerMissing = 0x80320007;
    const uint Allow = 0x1002, Block = 0x1001, Persistent = 1;
    const uint U8 = 1, U16 = 2, U32 = 3, U64 = 4, Blob = 12;

    static readonly Guid SublayerKey = new Guid("522061fc-5e1f-4b6f-9756-cc6227184d7f");
    static readonly Guid[] Layers = {
        new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
        new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"),
        new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f")
    };
    static readonly Guid InterfaceKey = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    static readonly Guid FlagsKey = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    static readonly Guid AppKey = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid IpKey = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static readonly Guid ProtocolKey = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");

    [StructLayout(LayoutKind.Sequential)] struct Display { internal IntPtr Name, Description; }
    [StructLayout(LayoutKind.Sequential)] struct ByteBlob { internal uint Length; internal IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] struct Value { internal uint Type; internal ulong Data; }
    [StructLayout(LayoutKind.Sequential)] struct Condition {
        internal Guid Field; internal uint Match; internal Value Value;
    }
    [StructLayout(LayoutKind.Sequential)] struct Action { internal uint Type; internal Guid Key; }
    [StructLayout(LayoutKind.Sequential)] struct Session {
        internal Guid Key; internal Display Display; internal uint Flags, Timeout, Pid;
        internal IntPtr Sid, Username; internal int KernelMode;
    }
    [StructLayout(LayoutKind.Sequential)] struct Sublayer {
        internal Guid Key; internal Display Display; internal uint Flags; internal IntPtr Provider;
        internal ByteBlob ProviderData; internal ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        internal Guid Key; internal Display Display; internal uint Flags; internal IntPtr Provider;
        internal ByteBlob ProviderData; internal Guid Layer, Sublayer; internal Value Weight;
        internal uint Count; internal IntPtr Conditions; internal Action Action; internal uint AlignContext;
        internal Guid Context; internal IntPtr Reserved; internal ulong Id; internal Value EffectiveWeight;
    }

    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr auth, ref Session session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Sublayer value, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter value, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr appId);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint ConvertInterfaceAliasToLuid(string alias, out ulong luid);

    static void Check(uint status, string action, uint tolerated = 0)
    {
        if (status != 0 && status != tolerated)
            throw new InvalidOperationException(action + " failed (0x" + status.ToString("X8") + ").");
    }

    static Guid FilterKey(int layer, int index)
    {
        return new Guid("98c50f84-9757-4170-912e-" + (layer * 16 + index + 1).ToString("x12"));
    }

    static Condition Is(Guid key, uint type, ulong data, uint match = 0)
    {
        return new Condition { Field = key, Match = match, Value = new Value { Type = type, Data = data } };
    }

    static unsafe void Add(IntPtr engine, bool trial, int layer, int index, string name, uint action, byte weight, params Condition[] conditions)
    {
        IntPtr display = Marshal.StringToHGlobalUni("PC-Masked: " + name);
        try {
            fixed (Condition* p = conditions) {
                var f = new Filter {
                    Key = FilterKey(layer, index), Display = new Display { Name = display },
                    Flags = trial ? 0u : Persistent, Layer = Layers[layer], Sublayer = SublayerKey,
                    Weight = new Value { Type = U8, Data = weight }, Count = (uint)conditions.Length,
                    Conditions = (IntPtr)p, Action = new Action { Type = action }
                };
                ulong id;
                Check(FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id), name);
            }
        } finally { Marshal.FreeHGlobal(display); }
    }

    static IntPtr Open(bool trial)
    {
        var s = new Session { Flags = trial ? 1u : 0u, Timeout = 3000 };
        IntPtr engine;
        Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, ref s, out engine), "Open WFP");
        return engine;
    }

    static bool IsArmed(IntPtr engine)
    {
        IntPtr result;
        Guid key = FilterKey(0, 0);
        uint status = FwpmFilterGetByKey0(engine, ref key, out result);
        if (status == FilterMissing) return false;
        Check(status, "Read protection");
        FwpmFreeMemory0(ref result);
        return true;
    }

    internal static bool ReadProtectionState()
    {
        IntPtr engine = Open(false);
        try { return IsArmed(engine); }
        finally { FwpmEngineClose0(engine); }
    }

    internal static string ProtectedMarker
    {
        get { return Path.Combine(DirectoryPath, "protection-enabled"); }
    }

    static void RememberProtection(bool armed)
    {
        try {
            if (armed) File.WriteAllText(ProtectedMarker, "enabled");
            else File.Delete(ProtectedMarker);
        } catch (IOException e) {
            Console.Error.WriteLine("Could not update the tray state: " + e.Message);
        } catch (UnauthorizedAccessException e) {
            Console.Error.WriteLine("Could not update the tray state: " + e.Message);
        }
    }

    static void DeleteFilters(IntPtr engine, bool removeLayer)
    {
        for (int layer = 0; layer < Layers.Length; layer++) {
            for (int index = 0; index < 5; index++) {
                Guid key = FilterKey(layer, index);
                Check(FwpmFilterDeleteByKey0(engine, ref key), "Remove managed filter", FilterMissing);
            }
        }
        if (removeLayer) {
            Guid layer = SublayerKey;
            Check(FwpmSubLayerDeleteByKey0(engine, ref layer), "Remove managed sublayer", SublayerMissing);
        }
    }

    static string DirectoryPath { get { return AppDomain.CurrentDomain.BaseDirectory; } }

    internal static string[] NetworkSettings()
    {
        string[] fields = File.ReadAllLines(Path.Combine(DirectoryPath, "network-settings.txt"));
        if (fields.Length != 4) throw new InvalidOperationException("The network settings file is invalid.");
        return fields;
    }

    static unsafe void Install(IntPtr engine, bool trial, ulong tunnelLuid)
    {
        string[] settings = NetworkSettings();
        ulong ethernet;
        Check(ConvertInterfaceAliasToLuid(settings[0], out ethernet), "Find the selected network adapter");
        byte[] address = IPAddress.Parse(settings[1]).GetAddressBytes();
        if (address.Length != 4) throw new InvalidOperationException("The transport requires an IPv4 server address.");
        uint server = ((uint)address[0] << 24) | ((uint)address[1] << 16) | ((uint)address[2] << 8) | address[3];
        ushort port = UInt16.Parse(settings[2]);
        IntPtr appId;
        string transport = File.ReadAllText(Path.Combine(DirectoryPath, "transport-path.txt")).Trim();
        Check(FwpmGetAppIdFromFileName0(transport, out appId), "Read transport identity");
        IntPtr display = Marshal.StringToHGlobalUni("PC-Masked leak protection");
        try {
            Check(FwpmTransactionBegin0(engine, 0), "Begin firewall transaction");
            try {
                if (!trial) DeleteFilters(engine, false);
                var sublayer = new Sublayer {
                    Key = SublayerKey, Flags = trial ? 0u : Persistent,
                    Display = new Display { Name = display }, Weight = 0xE000
                };
                Check(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "Add firewall sublayer", AlreadyExists);
                for (int layer = 0; layer < Layers.Length; layer++) {
                    Add(engine, trial, layer, 0, "block outside permitted flows", Block, 0);
                    Add(engine, trial, layer, 1, "allow loopback", Allow, 15, Is(FlagsKey, U32, 1, 6));
                    if (layer < 2 && tunnelLuid != 0)
                        Add(engine, trial, layer, 2, "allow PC-Masked interface", Allow, 14,
                            Is(InterfaceKey, U64, (ulong)&tunnelLuid));
                    if (layer % 2 == 0) {
                        Add(engine, trial, layer, 3, "allow only the transport to the VPS", Allow, 15,
                            Is(AppKey, Blob, (ulong)appId.ToInt64()), Is(IpKey, U32, server),
                            Is(ProtocolKey, U8, 17), Is(RemotePort, U16, port));
                        Add(engine, trial, layer, 4, "allow local IPv4 DHCP", Allow, 14,
                            Is(InterfaceKey, U64, (ulong)&ethernet), Is(ProtocolKey, U8, 17),
                            Is(LocalPort, U16, 68), Is(RemotePort, U16, 67));
                    }
                }
                Check(FwpmTransactionCommit0(engine), "Commit firewall transaction");
            } catch {
                FwpmTransactionAbort0(engine);
                throw;
            }
        } finally {
            Marshal.FreeHGlobal(display);
            FwpmFreeMemory0(ref appId);
        }
    }

    static ulong GetTunnel()
    {
        ulong luid;
        return ConvertInterfaceAliasToLuid(Tunnel, out luid) == 0 ? luid : 0;
    }

    static bool IsRunning(string name)
    {
        foreach (ServiceController service in ServiceController.GetServices()) {
            using (service) {
                if (service.ServiceName.Equals(name, StringComparison.OrdinalIgnoreCase))
                    return service.Status == ServiceControllerStatus.Running;
            }
        }
        return false;
    }

    static void CheckOtherTunnels()
    {
        foreach (ServiceController service in ServiceController.GetServices()) {
            using (service) {
                if (service.ServiceName.StartsWith("WireGuardTunnel$", StringComparison.OrdinalIgnoreCase)
                    && !service.ServiceName.Equals(TunnelService, StringComparison.OrdinalIgnoreCase)
                    && service.Status != ServiceControllerStatus.Stopped)
                    throw new InvalidOperationException("Turn off the other WireGuard profile before starting PC-Masked.");
            }
        }
    }

    static void WireGuard(string arguments)
    {
        string exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard", "wireguard.exe");
        using (Process process = Process.Start(new ProcessStartInfo(exe, arguments) { UseShellExecute = false, CreateNoWindow = true })) {
            if (!process.WaitForExit(15000) || process.ExitCode != 0)
                throw new InvalidOperationException("WireGuard did not complete the requested action.");
        }
    }

    static void StartTunnel()
    {
        using (var service = new ServiceController(TunnelService)) {
            ServiceControllerStatus status;
            try { status = service.Status; }
            catch (InvalidOperationException e) {
                var win32 = e.InnerException as Win32Exception;
                if (win32 == null || win32.NativeErrorCode != 1060) throw;
                string config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "WireGuard", "Data", "Configurations", Tunnel + ".conf.dpapi");
                WireGuard("/installtunnelservice \"" + config + "\"");
                return;
            }
            if (status == ServiceControllerStatus.Stopped) service.Start();
            service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
        }
    }

    static void Remove(IntPtr engine)
    {
        Check(FwpmTransactionBegin0(engine, 0), "Begin removal");
        try {
            DeleteFilters(engine, true);
            Check(FwpmTransactionCommit0(engine), "Commit removal");
        } catch {
            FwpmTransactionAbort0(engine);
            throw;
        }
    }

    static void Run(string mode, string[] args)
    {
        if (Marshal.SizeOf(typeof(Filter)) != 200 || Marshal.SizeOf(typeof(Condition)) != 40
            || Marshal.SizeOf(typeof(Session)) != 72 || Marshal.SizeOf(typeof(Sublayer)) != 72)
            throw new InvalidOperationException("Unexpected Windows firewall structure layout.");
        bool trial = mode == "trial";
        IntPtr engine = Open(trial);
        try {
            if (mode == "status" || mode == "sync-state") {
                bool armed = IsArmed(engine);
                if (mode == "sync-state") RememberProtection(armed);
                Console.WriteLine(armed ? "Protected" : "Off");
            } else if (mode == "disarm") {
                Remove(engine);
                RememberProtection(false);
                Console.WriteLine("Protection removed.");
            } else if (mode == "off") {
                if (IsRunning(TunnelService))
                    WireGuard("/uninstalltunnelservice " + Tunnel);
                Remove(engine);
                RememberProtection(false);
                Console.WriteLine("PC-Masked stopped; protection removed.");
            } else if (trial || mode == "arm" || mode == "on") {
                CheckOtherTunnels();
                ulong luid = GetTunnel();
                if (mode != "on" && luid == 0)
                    throw new InvalidOperationException("The PC-Masked interface must be active.");
                if (trial && IsArmed(engine))
                    throw new InvalidOperationException("Protection is already active.");
                bool previouslyArmed = IsArmed(engine);
                try {
                    Install(engine, trial, luid);
                    if (!trial) RememberProtection(true);
                    Console.WriteLine(trial ? "Temporary protection active." : "Protection active.");
                    if (trial) {
                        int seconds = args.Length == 2 ? Int32.Parse(args[1]) : 30;
                        if (seconds < 5 || seconds > 60) throw new ArgumentOutOfRangeException("seconds");
                        Thread.Sleep(seconds * 1000);
                    } else if (mode == "on" && !IsRunning(TunnelService)) {
                        StartTunnel();
                        luid = 0;
                        for (int i = 0; i < 40 && luid == 0; i++) {
                            Thread.Sleep(250);
                            luid = GetTunnel();
                        }
                        if (luid == 0) throw new InvalidOperationException("The PC-Masked interface did not appear.");
                        Install(engine, false, luid);
                    }
                } catch {
                    if (!trial && !previouslyArmed) {
                        Remove(engine);
                        RememberProtection(false);
                    }
                    throw;
                }
            } else {
                throw new ArgumentException("Expected on, off, arm, disarm, trial or status.");
            }
        } finally { FwpmEngineClose0(engine); }
    }

    static int Main(string[] args)
    {
        string mode = args.Length == 0 ? "" : args[0];
        using (var mutex = new Mutex(false, @"Global\PCMaskedGuardConfiguration")) {
            bool locked = false;
            try {
                locked = mutex.WaitOne(TimeSpan.FromSeconds(4));
                if (!locked) throw new InvalidOperationException("A protection change is already running.");
                Run(mode, args);
                return 0;
            } catch (Exception e) {
                Console.Error.WriteLine(e.Message);
                if (mode == "on" || mode == "off")
                    MessageBox.Show(e.Message, "PC-Masked", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            } finally { if (locked) mutex.ReleaseMutex(); }
        }
    }

}
