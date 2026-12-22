using BgpForge.Core;

namespace BgpForge.Tests;

public class RibAndPolicyTests
{
    private static Route MakeRoute(
        string peer = "peer-a",
        PeerKind source = PeerKind.EBgp,
        uint[]? path = null,
        uint localPref = 100,
        uint? med = null,
        int weight = 0,
        OriginType origin = OriginType.Igp,
        uint routerId = 0x0A000001,
        DateTimeOffset receivedAt = default,
        string prefix = "203.0.113.0/24") => new(
        Ipv4Prefix.Parse(prefix),
        new PathAttributes
        {
            Origin = origin,
            AsPath = path is null
                ? new List<AsPathSegment>()
                : new List<AsPathSegment> { new(AsPathSegmentType.AsSequence, path) },
            NextHop = 0x0A0000FE,
            LocalPref = localPref,
            Med = med,
        },
        peer, source, routerId, routerId, weight, ReceivedAt: receivedAt);

    [Fact]
    public void WeightBeatsLocalPref()
    {
        var heavy = MakeRoute(weight: 100, localPref: 50);
        var preferred = MakeRoute(peer: "peer-b", localPref: 500);
        Assert.True(BestPath.Compare(heavy, preferred, out var reason) < 0);
        Assert.Contains("weight", reason);
    }

    [Fact]
    public void LocalPrefBeatsShorterPath()
    {
        var shortPath = MakeRoute(path: new uint[] { 65001 }, localPref: 100);
        var longPreferred = MakeRoute(peer: "peer-b", path: new uint[] { 65002, 65003, 65004 }, localPref: 200);
        Assert.True(BestPath.Compare(longPreferred, shortPath, out var reason) < 0);
        Assert.Contains("local-pref", reason);
    }

    [Fact]
    public void ShorterPathWinsAtEqualLocalPref()
    {
        var a = MakeRoute(path: new uint[] { 65001, 65002 });
        var b = MakeRoute(peer: "peer-b", path: new uint[] { 65003 });
        Assert.True(BestPath.Compare(b, a, out var reason) < 0);
        Assert.Contains("AS_PATH", reason);
    }

    [Fact]
    public void OriginBreaksPathLengthTie()
    {
        var igp = MakeRoute(path: new uint[] { 65001 }, origin: OriginType.Igp);
        var incomplete = MakeRoute(peer: "peer-b", path: new uint[] { 65002 }, origin: OriginType.Incomplete);
        Assert.True(BestPath.Compare(igp, incomplete, out _) < 0);
    }

    [Fact]
    public void MedOnlyComparedFromSameNeighborAs()
    {
        var lowMed = MakeRoute(path: new uint[] { 65001, 65009 }, med: 10);
        var highMedSameNeighbor = MakeRoute(peer: "peer-b", path: new uint[] { 65001, 65008 }, med: 100);
        Assert.True(BestPath.Compare(lowMed, highMedSameNeighbor, out var reason) < 0);
        Assert.Contains("MED", reason);

        // Different neighbouring AS: MED must be ignored, so the older route wins instead.
        var t0 = DateTimeOffset.UnixEpoch;
        var older = MakeRoute(path: new uint[] { 65001 }, med: 999, receivedAt: t0);
        var newerLowMed = MakeRoute(peer: "peer-b", path: new uint[] { 65002 }, med: 1,
            receivedAt: t0.AddMinutes(5));
        Assert.True(BestPath.Compare(older, newerLowMed, out var reason2) < 0);
        Assert.Contains("oldest", reason2);
    }

    [Fact]
    public void EBgpBeatsIBgp()
    {
        var ebgp = MakeRoute(path: new uint[] { 65001 });
        var ibgp = MakeRoute(peer: "peer-b", source: PeerKind.IBgp, path: new uint[] { 65001 });
        Assert.True(BestPath.Compare(ebgp, ibgp, out var reason) < 0);
        Assert.Contains("eBGP over iBGP", reason);
    }

    [Fact]
    public void RouterIdIsTheFinalTiebreak()
    {
        var a = MakeRoute(path: new uint[] { 65001 }, routerId: 0x02020202);
        var b = MakeRoute(peer: "peer-b", path: new uint[] { 65001 }, routerId: 0x01010101);
        Assert.True(BestPath.Compare(b, a, out var reason) < 0);
        Assert.Contains("router-id", reason);
    }

    [Fact]
    public void WithdrawingBestPromotesRunnerUp()
    {
        var rib = new Rib();
        rib.AddRoute(MakeRoute(peer: "peer-a", path: new uint[] { 65001 }));
        rib.AddRoute(MakeRoute(peer: "peer-b", path: new uint[] { 65002, 65003 }));
        Assert.Equal("peer-a", rib.Best(Ipv4Prefix.Parse("203.0.113.0/24"))!.PeerName);

        rib.Withdraw("peer-a", Ipv4Prefix.Parse("203.0.113.0/24"));
        Assert.Equal("peer-b", rib.Best(Ipv4Prefix.Parse("203.0.113.0/24"))!.PeerName);
    }

    [Fact]
    public void LongestPrefixMatchLookup()
    {
        var rib = new Rib();
        rib.AddRoute(MakeRoute(peer: "peer-a", path: new uint[] { 65001 }, prefix: "10.0.0.0/8"));
        rib.AddRoute(MakeRoute(peer: "peer-b", path: new uint[] { 65002 }, prefix: "10.1.0.0/16"));
        var hit = rib.Lookup(Ipv4Prefix.ToUInt32(System.Net.IPAddress.Parse("10.1.2.3")));
        Assert.Equal("10.1.0.0/16", hit!.Prefix.ToString());
        Assert.Null(rib.Lookup(Ipv4Prefix.ToUInt32(System.Net.IPAddress.Parse("192.168.1.1"))));
    }

    [Fact]
    public void PrefixListFirstMatchAndGeLe()
    {
        var list = PrefixList.Parse(new[]
        {
            "deny 10.1.0.0/16 ge 16 le 32",
            "permit 10.0.0.0/8 ge 8 le 24",
        });
        Assert.False(list.Permits(Ipv4Prefix.Parse("10.1.2.0/24"))); // deny wins (first match)
        Assert.True(list.Permits(Ipv4Prefix.Parse("10.2.0.0/16")));
        Assert.False(list.Permits(Ipv4Prefix.Parse("10.2.0.0/25"))); // longer than le 24
        Assert.False(list.Permits(Ipv4Prefix.Parse("192.168.0.0/16"))); // implicit deny
    }

    [Fact]
    public void ImportPolicyFiltersAndTags()
    {
        var policy = new ImportPolicy
        {
            SetLocalPref = 250,
            AddCommunities = new List<uint> { Communities.NoExport },
        };
        var accepted = policy.Apply(MakeRoute(path: new uint[] { 65001 }));
        Assert.NotNull(accepted);
        Assert.Equal(250u, accepted!.LocalPref);
        Assert.Contains(Communities.NoExport, accepted.Attributes.Communities);

        // A /25 is longer than the default max prefix length and is dropped.
        Assert.Null(policy.Apply(MakeRoute(path: new uint[] { 65001 }, prefix: "203.0.113.0/25")));
    }

    [Fact]
    public void ExportPolicyPrependsAndSetsMed()
    {
        var attrs = MakeRoute(path: new uint[] { 65001 }).Attributes;
        var policy = new ExportPolicy { PrependLocalAs = 2, SetMed = 77 };
        policy.Apply(attrs, localAs: 65099);
        Assert.Equal("65099 65099 65001", attrs.AsPathString);
        Assert.Equal(77u, attrs.Med);
    }

    [Fact]
    public void DampingSuppressesAfterRepeatedFlapsAndRecovers()
    {
        var table = new DampingTable();
        var prefix = Ipv4Prefix.Parse("203.0.113.0/24");
        var t0 = DateTimeOffset.UnixEpoch;

        table.RecordFlap(prefix, "peer-a", t0);
        table.RecordFlap(prefix, "peer-a", t0.AddMinutes(1));
        Assert.False(table.IsSuppressed(prefix, "peer-a", t0.AddMinutes(1)));
        table.RecordFlap(prefix, "peer-a", t0.AddMinutes(2)); // penalty > 2000
        Assert.True(table.IsSuppressed(prefix, "peer-a", t0.AddMinutes(2)));
        Assert.Equal(3, table.FlapCount(prefix, "peer-a"));

        var reuseAt = table.ReuseAt(prefix, "peer-a", t0.AddMinutes(2));
        Assert.NotNull(reuseAt);
        Assert.False(table.IsSuppressed(prefix, "peer-a", reuseAt!.Value.AddMinutes(1)));
    }

    [Fact]
    public void DampingPenaltyDecaysWithHalfLife()
    {
        var table = new DampingTable(new DampingConfig(HalfLifeMinutes: 10));
        var prefix = Ipv4Prefix.Parse("203.0.113.0/24");
        var t0 = DateTimeOffset.UnixEpoch;
        table.RecordFlap(prefix, "peer-a", t0);
        var afterOneHalfLife = table.Penalty(prefix, "peer-a", t0.AddMinutes(10));
        Assert.InRange(afterOneHalfLife, 490, 510);
    }
}
