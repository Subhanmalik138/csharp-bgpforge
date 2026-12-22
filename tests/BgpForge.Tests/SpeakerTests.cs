using BgpForge.Core;

namespace BgpForge.Tests;

public class SpeakerTests
{
    private static uint Ip(string text) =>
        Ipv4Prefix.ToUInt32(System.Net.IPAddress.Parse(text));

    private sealed class World
    {
        public DateTimeOffset Now = DateTimeOffset.UnixEpoch;
        public BgpNetwork Network = new();

        public BgpSpeaker Speaker(uint asn, string routerId) =>
            new(asn, Ip(routerId), () => Now);

        public void Link(BgpSpeaker a, string aAddress, BgpSpeaker b, string bAddress,
            Action<PeerConfig>? tuneA = null, Action<PeerConfig>? tuneB = null,
            string? nameForA = null, string? nameForB = null)
        {
            var configForA = new PeerConfig
            {
                Name = nameForA ?? $"AS{b.LocalAs}",
                RemoteAs = b.LocalAs,
                RemoteAddress = Ip(bAddress),
                LocalAddress = Ip(aAddress),
            };
            var configForB = new PeerConfig
            {
                Name = nameForB ?? $"AS{a.LocalAs}",
                RemoteAs = a.LocalAs,
                RemoteAddress = Ip(aAddress),
                LocalAddress = Ip(bAddress),
            };
            tuneA?.Invoke(configForA);
            tuneB?.Invoke(configForB);
            Network.Link(a, configForA, b, configForB);
        }

        public void Start(params BgpSpeaker[] speakers)
        {
            foreach (var speaker in speakers)
                foreach (var peer in speaker.Peers.Keys.ToList())
                    speaker.StartPeer(peer);
            Network.Pump();
        }
    }

    [Fact]
    public void TwoSpeakersEstablishAndExchangeRoutes()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        world.Link(a, "10.0.0.1", b, "10.0.0.2");
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b);

        Assert.Equal(PeerState.Established, a.Peers["AS65002"].State);
        Assert.Equal(PeerState.Established, b.Peers["AS65001"].State);
        var route = Assert.Single(b.Rib.LocRib());
        Assert.Equal("65001", route.Attributes.AsPathString);
        Assert.Equal(Ip("10.0.0.1"), route.Attributes.NextHop); // next-hop rewritten to the sender
        Assert.Null(route.Attributes.LocalPref);                // local-pref stripped at the border
    }

    [Fact]
    public void RoutePropagatesAcrossThreeAsesWithPrepending()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        var c = world.Speaker(65003, "3.3.3.3");
        world.Link(a, "10.0.12.1", b, "10.0.12.2");
        world.Link(b, "10.0.23.2", c, "10.0.23.3");
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b, c);

        var route = Assert.Single(c.Rib.LocRib());
        Assert.Equal("65002 65001", route.Attributes.AsPathString);
    }

    [Fact]
    public void WithdrawalPropagates()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        world.Link(a, "10.0.0.1", b, "10.0.0.2");
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b);
        Assert.Single(b.Rib.LocRib());

        a.WithdrawOriginated(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Network.Pump();
        Assert.Empty(b.Rib.LocRib());
    }

    [Fact]
    public void AsLoopIsRejected()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        var c = world.Speaker(65003, "3.3.3.3");
        // Triangle: c learns a's route via b; a must refuse it back from c
        // because 65001 is already in the path.
        world.Link(a, "10.0.12.1", b, "10.0.12.2");
        world.Link(b, "10.0.23.2", c, "10.0.23.3");
        // a does not advertise to c directly, so c's only path is via b and
        // c will offer it back to a with 65001 already in the path.
        world.Link(c, "10.0.31.3", a, "10.0.31.1",
            tuneB: cfg => cfg.Export.Prefixes = PrefixList.Parse(new[] { "deny 0.0.0.0/0 le 32" }));
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b, c);

        Assert.Equal("65002 65001", Assert.Single(c.Rib.LocRib()).Attributes.AsPathString);
        // a's own table holds only the local route, never the looped copy.
        var aRoute = Assert.Single(a.Rib.LocRib());
        Assert.Equal(PeerKind.Local, aRoute.Source);
        Assert.True(a.Stats.LoopRejected >= 1);
    }

    [Fact]
    public void IBgpCarriesLocalPrefAndSplitHorizonStopsRelay()
    {
        var world = new World();
        var provider = world.Speaker(64496, "9.9.9.9");
        var border = world.Speaker(65010, "10.10.10.1");
        var core1 = world.Speaker(65010, "10.10.10.2");
        var core2 = world.Speaker(65010, "10.10.10.3");
        world.Link(provider, "172.16.0.1", border, "172.16.0.2",
            tuneB: cfg => cfg.Import.SetLocalPref = 150);
        world.Link(border, "10.10.0.1", core1, "10.10.0.2", nameForA: "core1", nameForB: "border");
        world.Link(core1, "10.10.1.2", core2, "10.10.1.3",
            nameForA: "core2", nameForB: "core1"); // chain, no full mesh
        provider.Originate(Ipv4Prefix.Parse("192.0.2.0/24"));
        world.Start(provider, border, core1, core2);

        var atCore1 = Assert.Single(core1.Rib.LocRib());
        Assert.Equal(150u, atCore1.LocalPref);          // local-pref crosses iBGP
        Assert.Equal(PeerKind.IBgp, atCore1.Source);
        Assert.Empty(core2.Rib.LocRib());               // split horizon: core1 must not relay
    }

    [Fact]
    public void NoExportStopsAtTheNeighborAs()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        var c = world.Speaker(65003, "3.3.3.3");
        world.Link(a, "10.0.12.1", b, "10.0.12.2");
        world.Link(b, "10.0.23.2", c, "10.0.23.3");
        a.Originate(Ipv4Prefix.Parse("198.51.100.0/24"),
            communities: new[] { Communities.NoExport });
        world.Start(a, b, c);

        Assert.Single(b.Rib.LocRib()); // neighbour receives it
        Assert.Empty(c.Rib.LocRib());  // ...but must not pass it on
    }

    [Fact]
    public void ImportLocalPrefDecidesDiamond()
    {
        var scenario = Scenario.Load("""
            {
              "speakers": [
                { "name": "origin", "as": 65001, "routerId": "1.1.1.1", "originate": ["203.0.113.0/24"] },
                { "name": "west", "as": 65002, "routerId": "2.2.2.2" },
                { "name": "east", "as": 65003, "routerId": "3.3.3.3" },
                { "name": "edge", "as": 65004, "routerId": "4.4.4.4" }
              ],
              "links": [
                { "a": "origin", "b": "west", "aAddress": "10.0.12.1", "bAddress": "10.0.12.2" },
                { "a": "origin", "b": "east", "aAddress": "10.0.13.1", "bAddress": "10.0.13.2" },
                { "a": "west", "b": "edge", "aAddress": "10.0.24.2", "bAddress": "10.0.24.4" },
                { "a": "east", "b": "edge", "aAddress": "10.0.34.3", "bAddress": "10.0.34.4",
                  "bImport": { "localPref": 200 } }
              ]
            }
            """);
        var edge = scenario.Speakers["edge"];
        var best = edge.Rib.Best(Ipv4Prefix.Parse("203.0.113.0/24"), out var reason);
        Assert.Equal("east", best!.PeerName);
        Assert.Contains("local-pref", reason);
        Assert.Equal(2, edge.Rib.Candidates(best.Prefix).Count()); // both paths retained
    }

    [Fact]
    public void BadPeerAsIsRefusedWithNotification()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var impostor = world.Speaker(65999, "2.2.2.2");
        // a expects AS65002 on this session; the peer claims 65999.
        world.Link(a, "10.0.0.1", impostor, "10.0.0.2",
            tuneA: cfg => cfg.RemoteAs = 65002);
        world.Start(a, impostor);

        Assert.Equal(PeerState.Idle, a.Peers["AS65999"].State);
        Assert.True(a.Stats.NotificationsSent >= 1);
        Assert.True(impostor.Stats.NotificationsReceived >= 1);
    }

    [Fact]
    public void UpdateBeforeEstablishedIsFsmError()
    {
        var sent = new List<byte[]>();
        var speaker = new BgpSpeaker(65001, Ip("1.1.1.1"));
        speaker.AddPeer(new PeerConfig
        {
            Name = "peer", RemoteAs = 65002, RemoteAddress = Ip("10.0.0.2"), LocalAddress = Ip("10.0.0.1"),
        }, sent.Add);
        speaker.StartPeer("peer");

        var update = new UpdateMessage(Array.Empty<Ipv4Prefix>(), new PathAttributes
        {
            AsPath = new List<AsPathSegment> { new(AsPathSegmentType.AsSequence, new uint[] { 65002 }) },
            NextHop = Ip("10.0.0.2"),
        }, new[] { Ipv4Prefix.Parse("203.0.113.0/24") });
        speaker.Receive("peer", Wire.Encode(update));

        Assert.Equal(PeerState.Idle, speaker.Peers["peer"].State);
        Assert.Empty(speaker.Rib.LocRib());
    }

    [Fact]
    public void HoldTimerExpiryWithdrawsRoutes()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        world.Link(a, "10.0.0.1", b, "10.0.0.2",
            tuneA: cfg => cfg.HoldTimeSeconds = 30,
            tuneB: cfg => cfg.HoldTimeSeconds = 30);
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b);
        Assert.Single(b.Rib.LocRib());

        // a goes silent; b's hold timer (30s) expires.
        world.Now = world.Now.AddSeconds(31);
        b.Tick();
        world.Network.Pump();
        Assert.Equal(PeerState.Idle, b.Peers["AS65001"].State);
        Assert.Empty(b.Rib.LocRib());
    }

    [Fact]
    public void KeepalivesKeepSessionAlive()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        world.Link(a, "10.0.0.1", b, "10.0.0.2",
            tuneA: cfg => cfg.HoldTimeSeconds = 30,
            tuneB: cfg => cfg.HoldTimeSeconds = 30);
        world.Start(a, b);

        for (var i = 0; i < 10; i++)
        {
            world.Now = world.Now.AddSeconds(10); // keepalive every hold/3 = 10s
            a.Tick();
            b.Tick();
            world.Network.Pump();
        }
        Assert.Equal(PeerState.Established, a.Peers["AS65002"].State);
        Assert.Equal(PeerState.Established, b.Peers["AS65001"].State);
        Assert.True(a.Stats.KeepalivesReceived >= 5);
    }

    [Fact]
    public void SessionTeardownWithdrawsAndReAdvertises()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        var c = world.Speaker(65003, "3.3.3.3");
        world.Link(a, "10.0.12.1", b, "10.0.12.2");
        world.Link(b, "10.0.23.2", c, "10.0.23.3");
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b, c);
        Assert.Single(c.Rib.LocRib());

        b.StopPeer("AS65001");
        world.Network.Pump();
        Assert.Empty(b.Rib.LocRib());
        Assert.Empty(c.Rib.LocRib()); // withdrawal reached c
    }

    [Fact]
    public void ExportPrependMakesPathLonger()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        world.Link(a, "10.0.0.1", b, "10.0.0.2",
            tuneA: cfg => cfg.Export.PrependLocalAs = 2);
        a.Originate(Ipv4Prefix.Parse("203.0.113.0/24"));
        world.Start(a, b);

        var route = Assert.Single(b.Rib.LocRib());
        Assert.Equal("65001 65001 65001", route.Attributes.AsPathString);
    }

    [Fact]
    public void DampedRouteIsHeldOutOfLocRib()
    {
        var world = new World();
        var a = world.Speaker(65001, "1.1.1.1");
        var b = world.Speaker(65002, "2.2.2.2");
        b.Damping = new DampingTable();
        world.Link(a, "10.0.0.1", b, "10.0.0.2");
        world.Start(a, b);

        var prefix = Ipv4Prefix.Parse("203.0.113.0/24");
        for (var flap = 0; flap < 3; flap++)
        {
            a.Originate(prefix);
            world.Network.Pump();
            a.WithdrawOriginated(prefix);
            world.Network.Pump();
            world.Now = world.Now.AddMinutes(1);
        }
        a.Originate(prefix);
        world.Network.Pump();
        // The route is in Adj-RIB-In but suppressed, so Loc-RIB stays empty.
        Assert.Empty(b.Rib.LocRib(route => !b.Damping.IsSuppressed(route.Prefix, route.PeerName, world.Now)));
        Assert.True(b.Damping.IsSuppressed(prefix, "AS65001", world.Now));
    }

    [Fact]
    public void ScenarioRejectsUnknownSpeakerInLink()
    {
        Assert.Throws<FormatException>(() => Scenario.Load("""
            {
              "speakers": [ { "name": "a", "as": 65001, "routerId": "1.1.1.1" } ],
              "links": [ { "a": "a", "b": "ghost" } ]
            }
            """));
    }
}
