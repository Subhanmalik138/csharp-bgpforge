using BgpForge.Core;

// BgpForge CLI. Commands grow with the engine; `decode`/`check` work on raw
// wire captures (hex) so a message can be inspected without a live session.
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
                  bgpforge decode <hex>     decode one BGP message from hex
                  bgpforge check  <hex>     validate one BGP message (exit 0 = valid, 2 = malformed)
                """);
            return args.Length == 0 ? 2 : 0;
        }

        try
        {
            return args[0] switch
            {
                "decode" when args.Length == 2 => Decode(args[1]),
                "check" when args.Length == 2 => Check(args[1]),
                _ => Unknown(args[0]),
            };
        }
        catch (BgpWireException ex)
        {
            Console.Error.WriteLine($"malformed message: {ex.Message}");
            return 2;
        }
        catch (FormatException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 2;
        }
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"unknown command '{command}' (try: bgpforge help)");
        return 2;
    }

    internal static byte[] ParseHex(string text)
    {
        var cleaned = text.Replace(" ", "").Replace(":", "").Replace("-", "");
        if (cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) cleaned = cleaned[2..];
        if (cleaned.Length % 2 != 0) throw new FormatException("hex input has an odd number of digits");
        return Convert.FromHexString(cleaned);
    }

    private static int Decode(string hex)
    {
        var message = Wire.Decode(ParseHex(hex));
        Console.WriteLine(Describe(message));
        return 0;
    }

    private static int Check(string hex)
    {
        var message = Wire.Decode(ParseHex(hex));
        Console.WriteLine($"valid {message.Type} message");
        return 0;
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
