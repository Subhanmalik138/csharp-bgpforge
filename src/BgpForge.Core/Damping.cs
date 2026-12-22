namespace BgpForge.Core;

/// <summary>RFC 2439 route-flap damping parameters, with the classic defaults.</summary>
public sealed record DampingConfig(
    double HalfLifeMinutes = 15,
    double SuppressThreshold = 2000,
    double ReuseThreshold = 750,
    double MaxSuppressMinutes = 60,
    double FlapPenalty = 1000)
{
    public static DampingConfig Default { get; } = new();

    /// <summary>Penalty ceiling implied by the max suppress time, so a route always recovers.</summary>
    public double MaxPenalty =>
        SuppressThreshold * Math.Pow(2, MaxSuppressMinutes / HalfLifeMinutes);
}

/// <summary>
/// Per-(prefix, peer) flap damping. Each withdrawal/re-announce cycle adds
/// penalty; penalty decays exponentially with the configured half-life. A
/// route whose penalty crosses the suppress threshold is held out of the
/// Loc-RIB until decay brings it under the reuse threshold. All time comes
/// from the caller, so behaviour is deterministic under test.
/// </summary>
public sealed class DampingTable(DampingConfig? config = null)
{
    private sealed class Entry
    {
        public double Penalty;
        public DateTimeOffset LastDecay;
        public bool Suppressed;
        public int Flaps;
    }

    private readonly DampingConfig _config = config ?? DampingConfig.Default;
    private readonly Dictionary<(Ipv4Prefix, string), Entry> _entries = new();

    public DampingConfig Config => _config;

    private Entry Get(Ipv4Prefix prefix, string peer, DateTimeOffset now)
    {
        if (!_entries.TryGetValue((prefix, peer), out var entry))
            _entries[(prefix, peer)] = entry = new Entry { LastDecay = now };
        Decay(entry, now);
        return entry;
    }

    private void Decay(Entry entry, DateTimeOffset now)
    {
        var minutes = (now - entry.LastDecay).TotalMinutes;
        if (minutes <= 0) return;
        entry.Penalty *= Math.Pow(0.5, minutes / _config.HalfLifeMinutes);
        entry.LastDecay = now;
        if (entry.Suppressed && entry.Penalty < _config.ReuseThreshold)
            entry.Suppressed = false;
    }

    /// <summary>Records one flap (the route was withdrawn or its attributes churned).</summary>
    public void RecordFlap(Ipv4Prefix prefix, string peer, DateTimeOffset now)
    {
        var entry = Get(prefix, peer, now);
        entry.Flaps++;
        entry.Penalty = Math.Min(entry.Penalty + _config.FlapPenalty, _config.MaxPenalty);
        if (entry.Penalty > _config.SuppressThreshold)
            entry.Suppressed = true;
    }

    public bool IsSuppressed(Ipv4Prefix prefix, string peer, DateTimeOffset now) =>
        _entries.TryGetValue((prefix, peer), out var entry) && Peek(entry, now);

    private bool Peek(Entry entry, DateTimeOffset now)
    {
        Decay(entry, now);
        return entry.Suppressed;
    }

    public double Penalty(Ipv4Prefix prefix, string peer, DateTimeOffset now) =>
        _entries.TryGetValue((prefix, peer), out var entry) ? DecayAndRead(entry, now) : 0;

    private double DecayAndRead(Entry entry, DateTimeOffset now)
    {
        Decay(entry, now);
        return entry.Penalty;
    }

    public int FlapCount(Ipv4Prefix prefix, string peer) =>
        _entries.TryGetValue((prefix, peer), out var entry) ? entry.Flaps : 0;

    /// <summary>When a suppressed route becomes eligible again, assuming no further flaps.</summary>
    public DateTimeOffset? ReuseAt(Ipv4Prefix prefix, string peer, DateTimeOffset now)
    {
        if (!_entries.TryGetValue((prefix, peer), out var entry)) return null;
        Decay(entry, now);
        if (!entry.Suppressed) return null;
        var halfLives = Math.Log2(entry.Penalty / _config.ReuseThreshold);
        return now + TimeSpan.FromMinutes(halfLives * _config.HalfLifeMinutes);
    }

    public IReadOnlyList<(Ipv4Prefix Prefix, string Peer, double Penalty, bool Suppressed, int Flaps)>
        Snapshot(DateTimeOffset now) =>
        _entries
            .Select(kv =>
            {
                Decay(kv.Value, now);
                return (kv.Key.Item1, kv.Key.Item2, kv.Value.Penalty, kv.Value.Suppressed, kv.Value.Flaps);
            })
            .OrderByDescending(e => e.Penalty)
            .ToList();
}
