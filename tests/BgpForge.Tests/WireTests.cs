using BgpForge.Core;

namespace BgpForge.Tests;

public class WireTests
{
    private static PathAttributes SampleAttrs() => new()
    {
        Origin = OriginType.Igp,
        AsPath = new List<AsPathSegment>
        {
            new(AsPathSegmentType.AsSequence, new uint[] { 65002, 65001 }),
        },
        NextHop = Ipv4Prefix.ToUInt32(System.Net.IPAddress.Parse("10.0.0.2")),
        Med = 50,
        LocalPref = 200,
        Communities = new List<uint> { Communities.NoExport, (65002u << 16) | 100 },
    };

    [Fact]
    public void KeepaliveIsJustTheHeader()
    {
        var bytes = Wire.Encode(new KeepaliveMessage());
        Assert.Equal(19, bytes.Length);
        Assert.All(bytes.Take(16), b => Assert.Equal(0xFF, b));
        Assert.IsType<KeepaliveMessage>(Wire.Decode(bytes));
    }

    [Fact]
    public void OpenRoundTripsWithCapabilities()
    {
        var open = new OpenMessage(65001, 90, 0x01010101, new[]
        {
            new Capability(Capability.Multiprotocol, new byte[] { 0, 1, 0, 1 }),
            new Capability(Capability.RouteRefresh, Array.Empty<byte>()),
            new Capability(Capability.FourOctetAs, Wire.U32Bytes(65001)),
        });
        var decoded = Assert.IsType<OpenMessage>(Wire.Decode(Wire.Encode(open)));
        Assert.Equal(65001u, decoded.MyAs);
        Assert.Equal((ushort)90, decoded.HoldTimeSeconds);
        Assert.Equal(0x01010101u, decoded.RouterId);
        Assert.Equal(3, decoded.Capabilities.Count);
    }

    [Fact]
    public void FourOctetAsUsesAsTransOnTheWire()
    {
        var open = new OpenMessage(4200000001, 180, 0x02020202, Array.Empty<Capability>());
        var bytes = Wire.Encode(open);
        // 2-octet field carries AS_TRANS; the real ASN rides in the capability.
        Assert.Equal(OpenMessage.AsTrans, (ushort)((bytes[20] << 8) | bytes[21]));
        var decoded = Assert.IsType<OpenMessage>(Wire.Decode(bytes));
        Assert.Equal(4200000001u, decoded.MyAs);
        Assert.True(decoded.SupportsFourOctetAs);
    }

    [Fact]
    public void UpdateRoundTripsAttributesAndPrefixes()
    {
        var update = new UpdateMessage(
            new[] { Ipv4Prefix.Parse("192.0.2.0/24") },
            SampleAttrs(),
            new[] { Ipv4Prefix.Parse("203.0.113.0/24"), Ipv4Prefix.Parse("198.51.100.128/25") });
        var decoded = Assert.IsType<UpdateMessage>(Wire.Decode(Wire.Encode(update)));
        Assert.Equal(update.Withdrawn, decoded.Withdrawn);
        Assert.Equal(update.Nlri, decoded.Nlri);
        Assert.Equal("65002 65001", decoded.Attributes!.AsPathString);
        Assert.Equal(50u, decoded.Attributes.Med);
        Assert.Equal(200u, decoded.Attributes.LocalPref);
        Assert.Contains(Communities.NoExport, decoded.Attributes.Communities);
    }

    [Fact]
    public void AsSetCountsAsOneHop()
    {
        var attrs = SampleAttrs();
        attrs.AsPath = new List<AsPathSegment>
        {
            new(AsPathSegmentType.AsSequence, new uint[] { 65002 }),
            new(AsPathSegmentType.AsSet, new uint[] { 65010, 65011, 65012 }),
        };
        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), attrs,
            new[] { Ipv4Prefix.Parse("203.0.113.0/24") });
        var decoded = Assert.IsType<UpdateMessage>(Wire.Decode(Wire.Encode(update)));
        Assert.Equal(2, decoded.Attributes!.AsPathLength);
        Assert.Equal("65002 {65010 65011 65012}", decoded.Attributes.AsPathString);
    }

    [Fact]
    public void TwoOctetAsPathEncoding()
    {
        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), SampleAttrs(),
            new[] { Ipv4Prefix.Parse("203.0.113.0/24") });
        var bytes = Wire.Encode(update, fourOctetAs: false);
        var decoded = Assert.IsType<UpdateMessage>(Wire.Decode(bytes, fourOctetAs: false));
        Assert.Equal("65002 65001", decoded.Attributes!.AsPathString);
    }

    [Fact]
    public void HugeAsnRejectedForTwoOctetPeer()
    {
        var attrs = SampleAttrs();
        attrs.AsPath = new List<AsPathSegment>
        {
            new(AsPathSegmentType.AsSequence, new uint[] { 4200000001 }),
        };
        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), attrs,
            new[] { Ipv4Prefix.Parse("203.0.113.0/24") });
        Assert.Throws<BgpWireException>(() => Wire.Encode(update, fourOctetAs: false));
    }

    [Fact]
    public void UnknownAttributeSurvivesRoundTrip()
    {
        var attrs = SampleAttrs();
        attrs.Unknown.Add((0xC0, 99, new byte[] { 1, 2, 3 }));
        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), attrs,
            new[] { Ipv4Prefix.Parse("203.0.113.0/24") });
        var decoded = Assert.IsType<UpdateMessage>(Wire.Decode(Wire.Encode(update)));
        var unknown = Assert.Single(decoded.Attributes!.Unknown);
        Assert.Equal((byte)99, unknown.Type);
        Assert.Equal(new byte[] { 1, 2, 3 }, unknown.Value);
    }

    [Fact]
    public void BadMarkerRejectedWithOffset()
    {
        var bytes = Wire.Encode(new KeepaliveMessage());
        bytes[3] = 0x00;
        var ex = Assert.Throws<BgpWireException>(() => Wire.Decode(bytes));
        Assert.Equal(3, ex.Offset);
    }

    [Fact]
    public void BadLengthRejected()
    {
        var bytes = Wire.Encode(new KeepaliveMessage());
        bytes[17] = 18; // below the 19-byte minimum
        Assert.Throws<BgpWireException>(() => Wire.Decode(bytes));
    }

    [Fact]
    public void TruncatedMessageRejected()
    {
        var bytes = Wire.Encode(new KeepaliveMessage()).Take(10).ToArray();
        Assert.Throws<BgpWireException>(() => Wire.Decode(bytes));
    }

    [Fact]
    public void PrefixWithHostBitsRejected()
    {
        // Hand-build an UPDATE announcing 203.0.113.129/25 (host bits set).
        var attrs = SampleAttrs();
        var good = Wire.Encode(new UpdateMessage(Array.Empty<Ipv4Prefix>(), attrs,
            new[] { Ipv4Prefix.Parse("203.0.113.128/25") }));
        good[^1] = 129; // last NLRI octet: 128 -> 129 sets a host bit
        Assert.Throws<BgpWireException>(() => Wire.Decode(good));
    }

    [Fact]
    public void InvalidOriginRejected()
    {
        var attrs = SampleAttrs();
        attrs.Origin = (OriginType)9;
        var bytes = Wire.Encode(new UpdateMessage(Array.Empty<Ipv4Prefix>(), attrs,
            new[] { Ipv4Prefix.Parse("203.0.113.0/24") }));
        Assert.Throws<BgpWireException>(() => Wire.Decode(bytes));
    }

    [Fact]
    public void MissingMandatoryAttributeRejected()
    {
        // Strip NEXT_HOP by encoding with an unknown attribute in its place is
        // awkward; instead craft bytes: UPDATE with only an ORIGIN attribute.
        var body = new List<byte> { 0, 0, 0, 4, 0x40, 1, 1, 0, 24, 203, 0, 113 };
        var bytes = new byte[19 + body.Count];
        Array.Fill(bytes, (byte)0xFF, 0, 16);
        bytes[16] = (byte)(bytes.Length >> 8);
        bytes[17] = (byte)bytes.Length;
        bytes[18] = 2;
        body.CopyTo(bytes, 19);
        var ex = Assert.Throws<BgpWireException>(() => Wire.Decode(bytes));
        Assert.Contains("AS_PATH", ex.Message);
    }

    [Fact]
    public void NotificationDescribesCease()
    {
        var note = new NotificationMessage(6, 2, Array.Empty<byte>());
        var decoded = Assert.IsType<NotificationMessage>(Wire.Decode(Wire.Encode(note)));
        Assert.Equal("cease: administrative shutdown", decoded.Describe());
    }

    [Fact]
    public void EndOfRibIsAnEmptyUpdate()
    {
        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), null, Array.Empty<Ipv4Prefix>());
        var decoded = Assert.IsType<UpdateMessage>(Wire.Decode(Wire.Encode(update)));
        Assert.True(decoded.IsEndOfRib);
    }

    [Fact]
    public void StreamDecoderHandlesSplitAndCoalescedMessages()
    {
        var open = Wire.Encode(new OpenMessage(65001, 90, 0x01010101, Array.Empty<Capability>()));
        var keepalive = Wire.Encode(new KeepaliveMessage());
        var stream = open.Concat(keepalive).ToArray();

        var decoder = new StreamDecoder();
        var messages = new List<BgpMessage>();
        foreach (var chunk in stream.Chunk(7)) // arbitrary TCP segmentation
            messages.AddRange(decoder.Feed(chunk));
        Assert.Equal(2, messages.Count);
        Assert.IsType<OpenMessage>(messages[0]);
        Assert.IsType<KeepaliveMessage>(messages[1]);
        Assert.Equal(0, decoder.BufferedBytes);
    }

    [Fact]
    public void PrefixMath()
    {
        var prefix = Ipv4Prefix.Parse("10.0.0.1/24"); // host bits masked off
        Assert.Equal("10.0.0.0/24", prefix.ToString());
        Assert.True(prefix.Contains(Ipv4Prefix.Parse("10.0.0.128/25")));
        Assert.False(prefix.Contains(Ipv4Prefix.Parse("10.0.1.0/24")));
        Assert.True(prefix.Overlaps(Ipv4Prefix.Parse("10.0.0.0/16")));
        Assert.False(prefix.Overlaps(Ipv4Prefix.Parse("192.168.0.0/16")));
        Assert.True(Ipv4Prefix.Default.Contains(prefix));
    }

    [Fact]
    public void CommunityParsing()
    {
        Assert.True(Communities.TryParse("NO_EXPORT", out var noExport));
        Assert.Equal(Communities.NoExport, noExport);
        Assert.True(Communities.TryParse("65001:100", out var custom));
        Assert.Equal("65001:100", Communities.Format(custom));
        Assert.False(Communities.TryParse("nonsense", out _));
    }
}
