namespace BgpForge.Core;

public enum PeerKind
{
    EBgp,
    IBgp,
    Local,
}

/// <summary>
/// One candidate path to a prefix, as stored in Adj-RIB-In (per peer) and
/// considered for Loc-RIB (the winner). Attributes are the post-import-policy
/// copy, so policy never mutates what arrived on the wire.
/// </summary>
public sealed record Route(
    Ipv4Prefix Prefix,
    PathAttributes Attributes,
    string PeerName,
    PeerKind Source,
    uint PeerRouterId,
    uint PeerAddress,
    int Weight = 0,
    uint IgpMetric = 0,
    DateTimeOffset ReceivedAt = default)
{
    public uint LocalPref => Attributes.LocalPref ?? 100;
    public uint Med => Attributes.Med ?? 0;
    public bool IsLocal => Source == PeerKind.Local;

    public string Summary =>
        $"{Prefix} via {Ipv4Prefix.ToAddress(Attributes.NextHop)} " +
        $"path [{Attributes.AsPathString}] origin {Attributes.Origin} " +
        $"localpref {LocalPref} med {Med} from {PeerName} ({Source})";
}

/// <summary>
/// The BGP best-path decision process. Steps run in the order real routers
/// document (weight, local-pref, locally originated, AS_PATH length, origin,
/// MED, eBGP-over-iBGP, IGP metric, oldest eBGP route, router-id, peer
/// address) and <see cref="Compare"/> reports which step decided, so a
/// `show route` style explanation is always available. MED is only compared
/// between paths from the same neighbouring AS, per RFC 4271 §9.1.2.2.
/// </summary>
public static class BestPath
{
    /// <summary>Returns negative when <paramref name="a"/> wins, positive when <paramref name="b"/> wins.</summary>
    public static int Compare(Route a, Route b, out string reason)
    {
        if (a.Weight != b.Weight)
        {
            reason = $"higher weight ({Math.Max(a.Weight, b.Weight)} > {Math.Min(a.Weight, b.Weight)})";
            return b.Weight.CompareTo(a.Weight);
        }
        if (a.LocalPref != b.LocalPref)
        {
            reason = $"higher local-pref ({Math.Max(a.LocalPref, b.LocalPref)} > {Math.Min(a.LocalPref, b.LocalPref)})";
            return b.LocalPref.CompareTo(a.LocalPref);
        }
        if (a.IsLocal != b.IsLocal)
        {
            reason = "locally originated";
            return a.IsLocal ? -1 : 1;
        }
        var pathA = a.Attributes.AsPathLength;
        var pathB = b.Attributes.AsPathLength;
        if (pathA != pathB)
        {
            reason = $"shorter AS_PATH ({Math.Min(pathA, pathB)} < {Math.Max(pathA, pathB)})";
            return pathA.CompareTo(pathB);
        }
        if (a.Attributes.Origin != b.Attributes.Origin)
        {
            reason = $"lower origin ({(a.Attributes.Origin < b.Attributes.Origin ? a : b).Attributes.Origin})";
            return a.Attributes.Origin.CompareTo(b.Attributes.Origin);
        }
        var neighborA = a.Attributes.NeighborAs;
        var neighborB = b.Attributes.NeighborAs;
        if (neighborA is not null && neighborA == neighborB && a.Med != b.Med)
        {
            reason = $"lower MED ({Math.Min(a.Med, b.Med)} < {Math.Max(a.Med, b.Med)}) from AS{neighborA}";
            return a.Med.CompareTo(b.Med);
        }
        if (a.Source != b.Source && (a.Source == PeerKind.EBgp || b.Source == PeerKind.EBgp))
        {
            reason = "eBGP over iBGP";
            return a.Source == PeerKind.EBgp ? -1 : 1;
        }
        if (a.IgpMetric != b.IgpMetric)
        {
            reason = $"lower IGP metric to next-hop ({Math.Min(a.IgpMetric, b.IgpMetric)} < {Math.Max(a.IgpMetric, b.IgpMetric)})";
            return a.IgpMetric.CompareTo(b.IgpMetric);
        }
        if (a.Source == PeerKind.EBgp && b.Source == PeerKind.EBgp && a.ReceivedAt != b.ReceivedAt)
        {
            reason = "oldest eBGP route";
            return a.ReceivedAt.CompareTo(b.ReceivedAt);
        }
        if (a.PeerRouterId != b.PeerRouterId)
        {
            reason = $"lower peer router-id ({Ipv4Prefix.ToAddress(Math.Min(a.PeerRouterId, b.PeerRouterId))})";
            return a.PeerRouterId.CompareTo(b.PeerRouterId);
        }
        if (a.PeerAddress != b.PeerAddress)
        {
            reason = $"lower peer address ({Ipv4Prefix.ToAddress(Math.Min(a.PeerAddress, b.PeerAddress))})";
            return a.PeerAddress.CompareTo(b.PeerAddress);
        }
        reason = "identical paths";
        return string.CompareOrdinal(a.PeerName, b.PeerName);
    }

    public static Route? Select(IEnumerable<Route> candidates, out string? reason)
    {
        Route? best = null;
        reason = null;
        foreach (var candidate in candidates)
        {
            if (best is null)
            {
                best = candidate;
                reason = "only path";
                continue;
            }
            if (Compare(candidate, best, out var why) < 0)
            {
                best = candidate;
                reason = why;
            }
        }
        return best;
    }
}

/// <summary>
/// Adj-RIB-In per peer plus the Loc-RIB winners. A prefix keeps every
/// candidate path, so withdrawing the best path immediately promotes the
/// runner-up instead of black-holing the prefix until peers re-advertise.
/// </summary>
public sealed class Rib
{
    private readonly Dictionary<string, Dictionary<Ipv4Prefix, Route>> _adjIn = new();
    private readonly Dictionary<Ipv4Prefix, Route> _local = new();

    public IReadOnlyDictionary<string, Dictionary<Ipv4Prefix, Route>> AdjRibIn => _adjIn;

    public void AddRoute(Route route)
    {
        if (route.IsLocal)
        {
            _local[route.Prefix] = route;
            return;
        }
        if (!_adjIn.TryGetValue(route.PeerName, out var table))
            _adjIn[route.PeerName] = table = new Dictionary<Ipv4Prefix, Route>();
        table[route.Prefix] = route;
    }

    /// <returns>The route that was removed, or null when the peer had not advertised it.</returns>
    public Route? Withdraw(string peerName, Ipv4Prefix prefix)
    {
        if (_adjIn.TryGetValue(peerName, out var table) && table.Remove(prefix, out var removed))
            return removed;
        return null;
    }

    public bool WithdrawLocal(Ipv4Prefix prefix) => _local.Remove(prefix);

    /// <summary>Drops every route learned from a peer (session teardown). Returns the affected prefixes.</summary>
    public IReadOnlyList<Ipv4Prefix> ClearPeer(string peerName)
    {
        if (!_adjIn.Remove(peerName, out var table)) return Array.Empty<Ipv4Prefix>();
        return table.Keys.ToList();
    }

    public IEnumerable<Route> Candidates(Ipv4Prefix prefix, Func<Route, bool>? eligible = null)
    {
        if (_local.TryGetValue(prefix, out var local) && (eligible is null || eligible(local)))
            yield return local;
        foreach (var table in _adjIn.Values)
            if (table.TryGetValue(prefix, out var route) && (eligible is null || eligible(route)))
                yield return route;
    }

    public Route? Best(Ipv4Prefix prefix, Func<Route, bool>? eligible = null) =>
        BestPath.Select(Candidates(prefix, eligible), out _);

    public Route? Best(Ipv4Prefix prefix, out string? reason, Func<Route, bool>? eligible = null) =>
        BestPath.Select(Candidates(prefix, eligible), out reason);

    public IReadOnlyList<Ipv4Prefix> AllPrefixes =>
        _local.Keys
            .Concat(_adjIn.Values.SelectMany(t => t.Keys))
            .Distinct()
            .OrderBy(p => p)
            .ToList();

    /// <summary>Loc-RIB: the winning route per prefix, sorted for stable display.</summary>
    public IReadOnlyList<Route> LocRib(Func<Route, bool>? eligible = null) =>
        AllPrefixes
            .Select(p => Best(p, eligible))
            .Where(r => r is not null)
            .Select(r => r!)
            .ToList();

    /// <summary>Longest-prefix match, the lookup a forwarding plane performs per packet.</summary>
    public Route? Lookup(uint address, Func<Route, bool>? eligible = null) =>
        LocRib(eligible)
            .Where(r => r.Prefix.Contains(address))
            .OrderByDescending(r => r.Prefix.Length)
            .FirstOrDefault();
}
