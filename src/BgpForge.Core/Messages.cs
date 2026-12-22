namespace BgpForge.Core;

public enum BgpMessageType : byte
{
    Open = 1,
    Update = 2,
    Notification = 3,
    Keepalive = 4,
    RouteRefresh = 5,
}

public enum OriginType : byte
{
    Igp = 0,
    Egp = 1,
    Incomplete = 2,
}

public enum AsPathSegmentType : byte
{
    AsSet = 1,
    AsSequence = 2,
}

/// <summary>One AS_PATH segment. An AS_SET counts as a single hop for path-length comparison.</summary>
public sealed record AsPathSegment(AsPathSegmentType Type, IReadOnlyList<uint> Asns)
{
    public int HopCount => Type == AsPathSegmentType.AsSet ? (Asns.Count == 0 ? 0 : 1) : Asns.Count;

    public override string ToString() =>
        Type == AsPathSegmentType.AsSet ? "{" + string.Join(" ", Asns) + "}" : string.Join(" ", Asns);
}

/// <summary>
/// The path attributes that travel with an UPDATE. Unknown attributes are kept
/// verbatim in <see cref="Unknown"/> so a decode/encode round trip is lossless.
/// </summary>
public sealed class PathAttributes
{
    public OriginType Origin { get; set; } = OriginType.Igp;
    public List<AsPathSegment> AsPath { get; set; } = new();
    public uint NextHop { get; set; }
    public uint? Med { get; set; }
    public uint? LocalPref { get; set; }
    public bool AtomicAggregate { get; set; }
    public (uint Asn, uint RouterId)? Aggregator { get; set; }
    public List<uint> Communities { get; set; } = new();
    public List<(byte Flags, byte Type, byte[] Value)> Unknown { get; set; } = new();

    public int AsPathLength => AsPath.Sum(s => s.HopCount);

    /// <summary>The neighbouring AS: first AS of the first sequence, or null for a local route.</summary>
    public uint? NeighborAs
    {
        get
        {
            foreach (var segment in AsPath)
                if (segment.Asns.Count > 0) return segment.Asns[0];
            return null;
        }
    }

    public bool PathContains(uint asn) => AsPath.Any(s => s.Asns.Contains(asn));

    public string AsPathString => AsPath.Count == 0 ? "(local)" : string.Join(" ", AsPath);

    public PathAttributes Clone() => new()
    {
        Origin = Origin,
        AsPath = AsPath.Select(s => new AsPathSegment(s.Type, s.Asns.ToList())).ToList(),
        NextHop = NextHop,
        Med = Med,
        LocalPref = LocalPref,
        AtomicAggregate = AtomicAggregate,
        Aggregator = Aggregator,
        Communities = Communities.ToList(),
        Unknown = Unknown.Select(u => (u.Flags, u.Type, (byte[])u.Value.Clone())).ToList(),
    };
}

public abstract record BgpMessage
{
    public abstract BgpMessageType Type { get; }
}

public sealed record Capability(byte Code, byte[] Value)
{
    public const byte Multiprotocol = 1;
    public const byte RouteRefresh = 2;
    public const byte FourOctetAs = 65;

    public string Describe() => Code switch
    {
        Multiprotocol when Value.Length == 4 =>
            $"multiprotocol AFI={(Value[0] << 8) | Value[1]} SAFI={Value[3]}",
        RouteRefresh => "route-refresh",
        FourOctetAs when Value.Length == 4 =>
            $"4-octet-as {(uint)(Value[0] << 24 | Value[1] << 16 | Value[2] << 8 | Value[3])}",
        _ => $"capability {Code} ({Value.Length} bytes)",
    };
}

/// <summary>
/// OPEN message. <see cref="MyAs"/> is the real (possibly 32-bit) AS number;
/// on the wire a value above 65535 is sent as AS_TRANS (23456) in the 2-octet
/// field plus the 4-octet-AS capability (RFC 6793).
/// </summary>
public sealed record OpenMessage(
    uint MyAs,
    ushort HoldTimeSeconds,
    uint RouterId,
    IReadOnlyList<Capability> Capabilities) : BgpMessage
{
    public const ushort AsTrans = 23456;
    public override BgpMessageType Type => BgpMessageType.Open;

    public bool SupportsFourOctetAs => Capabilities.Any(c => c.Code == Capability.FourOctetAs);
}

public sealed record UpdateMessage(
    IReadOnlyList<Ipv4Prefix> Withdrawn,
    PathAttributes? Attributes,
    IReadOnlyList<Ipv4Prefix> Nlri) : BgpMessage
{
    public override BgpMessageType Type => BgpMessageType.Update;
    public bool IsEndOfRib => Withdrawn.Count == 0 && Nlri.Count == 0 && Attributes is null;
}

public sealed record NotificationMessage(byte ErrorCode, byte ErrorSubcode, byte[] Data) : BgpMessage
{
    public override BgpMessageType Type => BgpMessageType.Notification;

    public string Describe() => (ErrorCode, ErrorSubcode) switch
    {
        (1, 1) => "message header error: connection not synchronized",
        (1, 2) => "message header error: bad message length",
        (1, 3) => "message header error: bad message type",
        (2, 1) => "OPEN error: unsupported version",
        (2, 2) => "OPEN error: bad peer AS",
        (2, 3) => "OPEN error: bad BGP identifier",
        (2, 4) => "OPEN error: unsupported optional parameter",
        (2, 6) => "OPEN error: unacceptable hold time",
        (3, 1) => "UPDATE error: malformed attribute list",
        (3, 2) => "UPDATE error: unrecognized well-known attribute",
        (3, 3) => "UPDATE error: missing well-known attribute",
        (3, 4) => "UPDATE error: attribute flags error",
        (3, 5) => "UPDATE error: attribute length error",
        (3, 6) => "UPDATE error: invalid ORIGIN",
        (3, 8) => "UPDATE error: invalid NEXT_HOP",
        (3, 11) => "UPDATE error: malformed AS_PATH",
        (4, _) => "hold timer expired",
        (5, _) => "finite state machine error",
        (6, 1) => "cease: maximum number of prefixes reached",
        (6, 2) => "cease: administrative shutdown",
        (6, 3) => "cease: peer de-configured",
        (6, 4) => "cease: administrative reset",
        (6, 5) => "cease: connection rejected",
        (6, 6) => "cease: other configuration change",
        (6, 7) => "cease: connection collision resolution",
        (6, 8) => "cease: out of resources",
        _ => $"error {ErrorCode}/{ErrorSubcode}",
    };
}

public sealed record KeepaliveMessage : BgpMessage
{
    public override BgpMessageType Type => BgpMessageType.Keepalive;
}

/// <summary>A malformed wire message. <see cref="Offset"/> points at the offending byte.</summary>
public sealed class BgpWireException(string message, int offset) : Exception($"{message} (at byte {offset})")
{
    public int Offset { get; } = offset;
}
