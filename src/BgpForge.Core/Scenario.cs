using System.Text.Json;
using System.Text.Json.Nodes;

namespace BgpForge.Core;

/// <summary>
/// Runs a whole topology from a JSON description: speakers, links with
/// per-side import/export policy, originated prefixes and a short action
/// script (originate / withdraw / stop-peer). The network is pumped to
/// convergence after every step, so the report shows the steady-state
/// Loc-RIB of every speaker — the same table `show ip bgp` would print.
/// </summary>
public sealed class Scenario
{
    public required IReadOnlyDictionary<string, BgpSpeaker> Speakers { get; init; }
    public required BgpNetwork Network { get; init; }
    public int MessagesDelivered { get; private set; }

    public static Scenario Load(string json, Func<DateTimeOffset>? clock = null)
    {
        var root = JsonNode.Parse(json)?.AsObject()
                   ?? throw new FormatException("scenario must be a JSON object");
        var network = new BgpNetwork();
        var speakers = new Dictionary<string, BgpSpeaker>();

        foreach (var node in root["speakers"]?.AsArray() ?? new JsonArray())
        {
            var spec = node!.AsObject();
            var name = Required(spec, "name");
            var asn = (uint)RequiredInt(spec, "as");
            var routerId = ParseAddress(Required(spec, "routerId"), "routerId");
            var speaker = new BgpSpeaker(asn, routerId, clock);
            if (spec["damping"]?.GetValue<bool>() == true)
                speaker.Damping = new DampingTable();
            speakers[name] = speaker;
        }
        if (speakers.Count == 0)
            throw new FormatException("scenario defines no speakers");

        foreach (var node in root["links"]?.AsArray() ?? new JsonArray())
        {
            var link = node!.AsObject();
            var aName = Required(link, "a");
            var bName = Required(link, "b");
            if (!speakers.TryGetValue(aName, out var a) || !speakers.TryGetValue(bName, out var b))
                throw new FormatException($"link references unknown speaker: {aName} - {bName}");
            var aAddress = ParseAddress(link["aAddress"]?.GetValue<string>() ?? "10.0.0.1", "aAddress");
            var bAddress = ParseAddress(link["bAddress"]?.GetValue<string>() ?? "10.0.0.2", "bAddress");
            var hold = (ushort)(link["holdTime"]?.GetValue<int>() ?? 90);

            var configForA = new PeerConfig
            {
                Name = bName,
                RemoteAs = b.LocalAs,
                RemoteAddress = bAddress,
                LocalAddress = aAddress,
                HoldTimeSeconds = hold,
                Import = ParseImport(link["aImport"]?.AsObject()),
                Export = ParseExport(link["aExport"]?.AsObject()),
            };
            var configForB = new PeerConfig
            {
                Name = aName,
                RemoteAs = a.LocalAs,
                RemoteAddress = aAddress,
                LocalAddress = bAddress,
                HoldTimeSeconds = hold,
                Import = ParseImport(link["bImport"]?.AsObject()),
                Export = ParseExport(link["bExport"]?.AsObject()),
            };
            network.Link(a, configForA, b, configForB);
        }

        var scenario = new Scenario { Speakers = speakers, Network = network };

        // Originate before sessions come up, like a router booting with its
        // network statements already configured.
        foreach (var node in root["speakers"]!.AsArray())
        {
            var spec = node!.AsObject();
            var speaker = speakers[Required(spec, "name")];
            foreach (var entry in spec["originate"]?.AsArray() ?? new JsonArray())
            {
                // Either "203.0.113.0/24" or {"prefix": "...", "communities": ["NO_EXPORT"], "med": 50}
                if (entry is JsonValue)
                {
                    speaker.Originate(Ipv4Prefix.Parse(entry.GetValue<string>()));
                }
                else
                {
                    var obj = entry!.AsObject();
                    var communities = obj["communities"]?.AsArray().Select(ParseCommunity).ToList();
                    var med = obj["med"] is { } m ? (uint)m.GetValue<int>() : (uint?)null;
                    speaker.Originate(Ipv4Prefix.Parse(Required(obj, "prefix")),
                        communities: communities, med: med);
                }
            }
        }

        foreach (var speaker in speakers.Values)
            foreach (var peer in speaker.Peers.Keys.ToList())
                speaker.StartPeer(peer);
        scenario.Pump();

        foreach (var node in root["actions"]?.AsArray() ?? new JsonArray())
        {
            var action = node!.AsObject();
            if (action["originate"]?.AsObject() is { } originate)
                Speaker(speakers, originate).Originate(Ipv4Prefix.Parse(Required(originate, "prefix")));
            else if (action["withdraw"]?.AsObject() is { } withdraw)
                Speaker(speakers, withdraw).WithdrawOriginated(Ipv4Prefix.Parse(Required(withdraw, "prefix")));
            else if (action["stopPeer"]?.AsObject() is { } stop)
                Speaker(speakers, stop).StopPeer(Required(stop, "peer"));
            else
                throw new FormatException($"unknown scenario action: {action.ToJsonString()}");
            scenario.Pump();
        }

        return scenario;
    }

    private void Pump() => MessagesDelivered += Network.Pump();

    private static BgpSpeaker Speaker(Dictionary<string, BgpSpeaker> speakers, JsonObject spec)
    {
        var name = Required(spec, "speaker");
        return speakers.TryGetValue(name, out var speaker)
            ? speaker
            : throw new FormatException($"action references unknown speaker '{name}'");
    }

    private static ImportPolicy ParseImport(JsonObject? spec)
    {
        var policy = new ImportPolicy();
        if (spec is null) return policy;
        if (spec["localPref"] is { } pref) policy.SetLocalPref = (uint)pref.GetValue<int>();
        if (spec["weight"] is { } weight) policy.SetWeight = weight.GetValue<int>();
        if (spec["maxPrefixLength"] is { } max) policy.MaxPrefixLength = max.GetValue<int>();
        if (spec["prefixes"]?.AsArray() is { } prefixes)
            policy.Prefixes = PrefixList.Parse(prefixes.Select(p => p!.GetValue<string>()));
        if (spec["communities"]?.AsArray() is { } communities)
            policy.AddCommunities = communities.Select(ParseCommunity).ToList();
        return policy;
    }

    private static ExportPolicy ParseExport(JsonObject? spec)
    {
        var policy = new ExportPolicy();
        if (spec is null) return policy;
        if (spec["prepend"] is { } prepend) policy.PrependLocalAs = prepend.GetValue<int>();
        if (spec["med"] is { } med) policy.SetMed = (uint)med.GetValue<int>();
        if (spec["stripCommunities"] is { } strip) policy.StripCommunities = strip.GetValue<bool>();
        if (spec["prefixes"]?.AsArray() is { } prefixes)
            policy.Prefixes = PrefixList.Parse(prefixes.Select(p => p!.GetValue<string>()));
        if (spec["communities"]?.AsArray() is { } communities)
            policy.AddCommunities = communities.Select(ParseCommunity).ToList();
        return policy;
    }

    private static uint ParseCommunity(JsonNode? node)
    {
        var text = node!.GetValue<string>();
        return Communities.TryParse(text, out var community)
            ? community
            : throw new FormatException($"invalid community '{text}'");
    }

    private static string Required(JsonObject spec, string key) =>
        spec[key]?.GetValue<string>() ?? throw new FormatException($"missing '{key}' in scenario");

    private static int RequiredInt(JsonObject spec, string key) =>
        spec[key]?.GetValue<int>() ?? throw new FormatException($"missing '{key}' in scenario");

    private static uint ParseAddress(string text, string field) =>
        Ipv4Prefix.TryParseAddress(text, out var value)
            ? value
            : throw new FormatException($"invalid IPv4 address for {field}: '{text}'");

    /// <summary>Human-readable Loc-RIB for every speaker, with the winning-path reason.</summary>
    public string Report()
    {
        var lines = new List<string>();
        foreach (var (name, speaker) in Speakers.OrderBy(kv => kv.Key))
        {
            lines.Add($"{name} (AS{speaker.LocalAs}, router-id {Ipv4Prefix.ToAddress(speaker.RouterId)})");
            var locRib = speaker.Rib.LocRib();
            if (locRib.Count == 0) lines.Add("  (no routes)");
            foreach (var route in locRib)
            {
                speaker.Rib.Best(route.Prefix, out var reason);
                lines.Add($"  {route.Summary}  [best: {reason}]");
            }
        }
        return string.Join(Environment.NewLine, lines);
    }

    public string ReportJson()
    {
        var root = new JsonObject
        {
            ["messagesDelivered"] = MessagesDelivered,
            ["speakers"] = new JsonArray(Speakers.OrderBy(kv => kv.Key).Select(kv =>
            {
                var (name, speaker) = kv;
                return (JsonNode)new JsonObject
                {
                    ["name"] = name,
                    ["as"] = speaker.LocalAs,
                    ["routerId"] = Ipv4Prefix.ToAddress(speaker.RouterId).ToString(),
                    ["peers"] = new JsonArray(speaker.Peers.Values.Select(p => (JsonNode)new JsonObject
                    {
                        ["name"] = p.Config.Name,
                        ["remoteAs"] = p.Config.RemoteAs,
                        ["state"] = p.State.ToString(),
                    }).ToArray()),
                    ["routes"] = new JsonArray(speaker.Rib.LocRib().Select(route =>
                    {
                        speaker.Rib.Best(route.Prefix, out var reason);
                        return (JsonNode)new JsonObject
                        {
                            ["prefix"] = route.Prefix.ToString(),
                            ["nextHop"] = Ipv4Prefix.ToAddress(route.Attributes.NextHop).ToString(),
                            ["asPath"] = route.Attributes.AsPathString,
                            ["origin"] = route.Attributes.Origin.ToString(),
                            ["localPref"] = route.LocalPref,
                            ["med"] = route.Med,
                            ["peer"] = route.PeerName,
                            ["source"] = route.Source.ToString(),
                            ["bestReason"] = reason,
                            ["communities"] = new JsonArray(route.Attributes.Communities
                                .Select(c => (JsonNode)Communities.Format(c)).ToArray()),
                        };
                    }).ToArray()),
                };
            }).ToArray()),
        };
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }
}
