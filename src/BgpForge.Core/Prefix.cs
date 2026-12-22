using System.Net;

namespace BgpForge.Core;

/// <summary>
/// An IPv4 CIDR prefix in canonical form (host bits always zero).
/// Stored as a 32-bit network address plus a prefix length, which makes
/// containment, overlap and longest-prefix-match checks cheap bit operations.
/// </summary>
public readonly record struct Ipv4Prefix(uint Network, int Length) : IComparable<Ipv4Prefix>
{
    public static Ipv4Prefix Default => new(0, 0);

    public uint Mask => Length == 0 ? 0u : 0xFFFF_FFFFu << (32 - Length);
    public uint Broadcast => Network | ~Mask;
    public IPAddress NetworkAddress => new(BitConverter.GetBytes(Network).Reverse().ToArray());

    public static Ipv4Prefix Create(uint address, int length)
    {
        if (length is < 0 or > 32)
            throw new ArgumentOutOfRangeException(nameof(length), "prefix length must be 0..32");
        var mask = length == 0 ? 0u : 0xFFFF_FFFFu << (32 - length);
        return new Ipv4Prefix(address & mask, length);
    }

    public static Ipv4Prefix Parse(string text)
    {
        if (!TryParse(text, out var prefix))
            throw new FormatException($"invalid IPv4 prefix: '{text}' (expected a.b.c.d/len)");
        return prefix;
    }

    /// <summary>Parses a.b.c.d/len. Host bits are masked off, so 10.0.0.1/24 becomes 10.0.0.0/24.</summary>
    public static bool TryParse(string? text, out Ipv4Prefix prefix)
    {
        prefix = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var slash = text.IndexOf('/');
        if (slash < 0) return false;
        if (!IPAddress.TryParse(text[..slash], out var ip) ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        if (!int.TryParse(text[(slash + 1)..], out var length) || length is < 0 or > 32) return false;
        prefix = Create(ToUInt32(ip), length);
        return true;
    }

    public static uint ToUInt32(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4) throw new ArgumentException("not an IPv4 address", nameof(ip));
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    public static IPAddress ToAddress(uint value) =>
        new(new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value });

    public static bool TryParseAddress(string? text, out uint value)
    {
        value = 0;
        if (!IPAddress.TryParse(text, out var ip) ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        value = ToUInt32(ip);
        return true;
    }

    public bool Contains(uint address) => (address & Mask) == Network;

    public bool Contains(Ipv4Prefix other) =>
        Length <= other.Length && (other.Network & Mask) == Network;

    public bool Overlaps(Ipv4Prefix other) => Contains(other.Network) || other.Contains(Network);

    /// <summary>True when this prefix is a strict subnet of <paramref name="other"/>.</summary>
    public bool IsSubnetOf(Ipv4Prefix other) => Length > other.Length && other.Contains(this);

    public int CompareTo(Ipv4Prefix other)
    {
        var byNetwork = Network.CompareTo(other.Network);
        return byNetwork != 0 ? byNetwork : Length.CompareTo(other.Length);
    }

    public override string ToString() => $"{ToAddress(Network)}/{Length}";
}

/// <summary>Well-known BGP community values (RFC 1997) plus formatting helpers.</summary>
public static class Communities
{
    public const uint NoExport = 0xFFFF_FF01;
    public const uint NoAdvertise = 0xFFFF_FF02;
    public const uint NoExportSubconfed = 0xFFFF_FF03;

    public static string Format(uint community) => community switch
    {
        NoExport => "NO_EXPORT",
        NoAdvertise => "NO_ADVERTISE",
        NoExportSubconfed => "NO_EXPORT_SUBCONFED",
        _ => $"{community >> 16}:{community & 0xFFFF}",
    };

    public static bool TryParse(string text, out uint community)
    {
        community = text.ToUpperInvariant() switch
        {
            "NO_EXPORT" => NoExport,
            "NO_ADVERTISE" => NoAdvertise,
            "NO_EXPORT_SUBCONFED" => NoExportSubconfed,
            _ => 0,
        };
        if (community != 0) return true;
        var parts = text.Split(':');
        if (parts.Length == 2 &&
            uint.TryParse(parts[0], out var hi) && hi <= 0xFFFF &&
            uint.TryParse(parts[1], out var lo) && lo <= 0xFFFF)
        {
            community = (hi << 16) | lo;
            return true;
        }
        return false;
    }
}
