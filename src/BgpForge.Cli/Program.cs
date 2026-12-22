using BgpForge.Core;

// BgpForge CLI: inspect raw wire captures, run a topology scenario, or watch
// the built-in diamond topology converge and pick a best path.
return Cli.Run(args);

internal static class Cli
{
    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Console.WriteLine("""
                bgpforge — BGP-4 routing engine and wire inspector

                Usage:
                  bgpforge demo [--json]                 diamond topology: converge, best path, withdraw
                  bgpforge simulate <file> [--json]      run a JSON topology scenario
                  bgpforge decode <hex> [--2byte-as]     decode one BGP message from hex
                  bgpforge decode --file <path>          decode concatenated messages from a binary file
                  bgpforge check <hex>                   validate a message (exit 0 = valid, 2 = malformed)
                  bgpforge encode-open --as <asn> --router-id <ip> [--hold <seconds>]

                Exit codes: 0 success, 2 usage error or malformed input.
                """);
            return args.Length == 0 ? 2 : 0;
        }

        try
        {
            return args[0] switch
            {
                "demo" => Demo(args.Contains("--json")),
                "simulate" when args.Length >= 2 => Simulate(args[1], args.Contains("--json")),
                "decode" => Decode(args[1..]),
                "check" when args.Length >= 2 => Check(args[1], args.Contains("--2byte-as")),
                "encode-open" => EncodeOpen(args[1..]),
                _ => Unknown(args[0]),
            };
        }
        catch (Exception ex) when (ex is BgpWireException or FormatException or IOException
                                       or System.Text.Json.JsonException)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 2;
        }
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"unknown command '{command}' (try: bgpforge help)");
        return 2;
    }

    // A diamond: AS65001 originates 203.0.113.0/24; AS65004 can reach it via
    // AS65002 or AS65003 with equal path length, and prefers AS65003 because
    // import policy raises local-pref on that session. A second prefix tagged
    // NO_EXPORT must stop at AS65002/AS65003 and never reach AS65004.
    private static int Demo(bool json)
    {
        const string scenario = """
            {
              "speakers": [
                { "name": "origin", "as": 65001, "routerId": "1.1.1.1",
                  "originate": ["203.0.113.0/24", { "prefix": "198.51.100.0/24", "communities": ["NO_EXPORT"] }] },
                { "name": "west",   "as": 65002, "routerId": "2.2.2.2" },
                { "name": "east",   "as": 65003, "routerId": "3.3.3.3" },
                { "name": "edge",   "as": 65004, "routerId": "4.4.4.4" }
              ],
              "links": [
                { "a": "origin", "b": "west", "aAddress": "10.0.12.1", "bAddress": "10.0.12.2" },
                { "a": "origin", "b": "east", "aAddress": "10.0.13.1", "bAddress": "10.0.13.2" },
                { "a": "west", "b": "edge", "aAddress": "10.0.24.2", "bAddress": "10.0.24.4" },
                { "a": "east", "b": "edge", "aAddress": "10.0.34.3", "bAddress": "10.0.34.4",
                  "bImport": { "localPref": 200 } }
              ]
            }
            """;

        var loaded = Scenario.Load(scenario);
        if (json)
        {
            Console.WriteLine(loaded.ReportJson());
            return 0;
        }

        Console.WriteLine($"Converged after {loaded.MessagesDelivered} wire messages.");
        Console.WriteLine();
        Console.WriteLine(loaded.Report());
        Console.WriteLine();
        Console.WriteLine("Note: 198.51.100.0/24 never reaches edge (NO_EXPORT stops re-advertisement),");
        Console.WriteLine("and edge prefers the east path on local-pref despite equal AS_PATH length.");
        return 0;
    }

    private static int Simulate(string path, bool json)
    {
        var scenario = Scenario.Load(File.ReadAllText(path));
        Console.WriteLine(json ? scenario.ReportJson() : scenario.Report());
        if (!json)
            Console.WriteLine($"\n({scenario.MessagesDelivered} wire messages delivered)");
        return 0;
    }

    private static int Decode(string[] args)
    {
        var twoByteAs = args.Contains("--2byte-as");
        var fileIndex = Array.IndexOf(args, "--file");
        if (fileIndex >= 0)
        {
            if (fileIndex + 1 >= args.Length)
            {
                Console.Error.WriteLine("decode --file needs a path");
                return 2;
            }
            var decoder = new StreamDecoder(fourOctetAs: !twoByteAs);
            var messages = decoder.Feed(File.ReadAllBytes(args[fileIndex + 1]));
            foreach (var message in messages) Console.WriteLine(Describe(message));
            if (decoder.BufferedBytes > 0)
            {
                Console.Error.WriteLine($"trailing {decoder.BufferedBytes} byte(s) form an incomplete message");
                return 2;
            }
            return 0;
        }

        var hex = args.FirstOrDefault(a => !a.StartsWith("--"));
        if (hex is null)
        {
            Console.Error.WriteLine("decode needs a hex string or --file <path>");
            return 2;
        }
        Console.WriteLine(Describe(Wire.Decode(ParseHex(hex), fourOctetAs: !twoByteAs)));
        return 0;
    }

    private static int Check(string hex, bool twoByteAs)
    {
        var message = Wire.Decode(ParseHex(hex), fourOctetAs: !twoByteAs);
        Console.WriteLine($"valid {message.Type} message");
        return 0;
    }

    private static int EncodeOpen(string[] args)
    {
        string? asn = null, routerId = null, hold = null;
        for (var i = 0; i + 1 < args.Length; i += 2)
        {
            switch (args[i])
            {
                case "--as": asn = args[i + 1]; break;
                case "--router-id": routerId = args[i + 1]; break;
                case "--hold": hold = args[i + 1]; break;
                default:
                    Console.Error.WriteLine($"unknown option '{args[i]}'");
                    return 2;
            }
        }
        if (asn is null || routerId is null ||
            !uint.TryParse(asn, out var asnValue) ||
            !Ipv4Prefix.TryParseAddress(routerId, out var routerIdValue))
        {
            Console.Error.WriteLine("encode-open needs --as <asn> --router-id <ip> [--hold <seconds>]");
            return 2;
        }
        var holdSeconds = hold is null ? (ushort)90 : ushort.Parse(hold);
        var open = new OpenMessage(asnValue, holdSeconds, routerIdValue, new[]
        {
            new Capability(Capability.Multiprotocol, new byte[] { 0, 1, 0, 1 }),
            new Capability(Capability.RouteRefresh, Array.Empty<byte>()),
            new Capability(Capability.FourOctetAs, Wire.U32Bytes(asnValue)),
        });
        Console.WriteLine(Convert.ToHexString(Wire.Encode(open)).ToLowerInvariant());
        return 0;
    }

    internal static byte[] ParseHex(string text)
    {
        var cleaned = text.Replace(" ", "").Replace(":", "").Replace("-", "");
        if (cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) cleaned = cleaned[2..];
        if (cleaned.Length % 2 != 0) throw new FormatException("hex input has an odd number of digits");
        return Convert.FromHexString(cleaned);
    }

    internal static string Describe(BgpMessage message) => message switch
    {
        OpenMessage open =>
            $"OPEN  AS{open.MyAs}  router-id {Ipv4Prefix.ToAddress(open.RouterId)}  " +
            $"hold-time {open.HoldTimeSeconds}s  capabilities: " +
            (open.Capabilities.Count == 0 ? "(none)" : string.Join(", ", open.Capabilities.Select(c => c.Describe()))),
        UpdateMessage update => DescribeUpdate(update),
        NotificationMessage note => $"NOTIFICATION  {note.Describe()}" +
            (note.Data.Length > 0 ? $"  data {Convert.ToHexString(note.Data).ToLowerInvariant()}" : ""),
        KeepaliveMessage => "KEEPALIVE",
        _ => message.Type.ToString(),
    };

    private static string DescribeUpdate(UpdateMessage update)
    {
        if (update.IsEndOfRib) return "UPDATE  (End-of-RIB)";
        var lines = new List<string> { "UPDATE" };
        foreach (var prefix in update.Withdrawn) lines.Add($"  withdraw {prefix}");
        if (update.Attributes is { } a)
        {
            lines.Add($"  origin {a.Origin}  as-path {a.AsPathString}  next-hop {Ipv4Prefix.ToAddress(a.NextHop)}");
            if (a.Med is { } med) lines.Add($"  med {med}");
            if (a.LocalPref is { } pref) lines.Add($"  local-pref {pref}");
            if (a.Communities.Count > 0)
                lines.Add($"  communities {string.Join(" ", a.Communities.Select(Communities.Format))}");
        }
        foreach (var prefix in update.Nlri) lines.Add($"  announce {prefix}");
        return string.Join(Environment.NewLine, lines);
    }
}
