namespace BgpForge.Core;

/// <summary>
/// A prefix-list entry: matches a prefix that falls inside <see cref="Prefix"/>
/// with a length between <see cref="MinLength"/> and <see cref="MaxLength"/>
/// (the classic `permit 10.0.0.0/8 ge 16 le 24` shape). Entries are evaluated
/// in order; the first match decides.
/// </summary>
public sealed record PrefixListEntry(bool Permit, Ipv4Prefix Prefix, int? MinLength = null, int? MaxLength = null)
{
    public bool Matches(Ipv4Prefix candidate)
    {
        if (!Prefix.Contains(candidate)) return false;
        var min = MinLength ?? Prefix.Length;
        var max = MaxLength ?? Prefix.Length;
        return candidate.Length >= min && candidate.Length <= max;
    }

    public static PrefixListEntry Parse(string text)
    {
        // "permit 10.0.0.0/8 ge 16 le 24" / "deny 0.0.0.0/0"
        var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
            throw new FormatException($"invalid prefix-list entry: '{text}'");
        var permit = parts[0].ToLowerInvariant() switch
        {
            "permit" or "allow" => true,
            "deny" => false,
            _ => throw new FormatException($"prefix-list entry must start with permit/deny: '{text}'"),
        };
        int? min = null, max = null;
        for (var i = 2; i + 1 < parts.Length; i += 2)
        {
            if (!int.TryParse(parts[i + 1], out var value) || value is < 0 or > 32)
                throw new FormatException($"bad length in prefix-list entry: '{text}'");
            switch (parts[i].ToLowerInvariant())
            {
                case "ge": min = value; break;
                case "le": max = value; break;
                default: throw new FormatException($"expected ge/le in prefix-list entry: '{text}'");
            }
        }
        return new PrefixListEntry(permit, Ipv4Prefix.Parse(parts[1]), min, max);
    }

    public override string ToString() =>
        $"{(Permit ? "permit" : "deny")} {Prefix}" +
        (MinLength is { } ge ? $" ge {ge}" : "") +
        (MaxLength is { } le ? $" le {le}" : "");
}

public sealed class PrefixList(IReadOnlyList<PrefixListEntry> entries)
{
    public static PrefixList PermitAll { get; } =
        new(new[] { new PrefixListEntry(true, Ipv4Prefix.Default, 0, 32) });

    public IReadOnlyList<PrefixListEntry> Entries { get; } = entries;

    /// <summary>First match wins; no match is an implicit deny, like a real prefix-list.</summary>
    public bool Permits(Ipv4Prefix prefix)
    {
        foreach (var entry in Entries)
            if (entry.Matches(prefix)) return entry.Permit;
        return false;
    }

    public static PrefixList Parse(IEnumerable<string> lines) =>
        new(lines.Select(PrefixListEntry.Parse).ToList());
}

/// <summary>
/// Import policy applied to routes learned from one peer, before they enter
/// Adj-RIB-In: prefix filtering, local-pref/weight assignment (how an AS
/// prefers one exit over another) and community tagging.
/// </summary>
public sealed class ImportPolicy
{
    public PrefixList Prefixes { get; set; } = PrefixList.PermitAll;
    public uint? SetLocalPref { get; set; }
    public int? SetWeight { get; set; }
    public List<uint> AddCommunities { get; set; } = new();
    public int MaxPrefixLength { get; set; } = 24; // longer than /24 is usually a leak or a typo

    /// <returns>The route to store, or null when policy rejects it.</returns>
    public Route? Apply(Route route)
    {
        if (route.Prefix.Length > MaxPrefixLength) return null;
        if (!Prefixes.Permits(route.Prefix)) return null;

        var attrs = route.Attributes.Clone();
        if (SetLocalPref is { } pref) attrs.LocalPref = pref;
        foreach (var community in AddCommunities)
            if (!attrs.Communities.Contains(community)) attrs.Communities.Add(community);

        return route with { Attributes = attrs, Weight = SetWeight ?? route.Weight };
    }
}

/// <summary>
/// Export policy applied per peer when advertising the Loc-RIB winner:
/// prefix filtering, AS_PATH prepending (traffic engineering), MED setting
/// and community stripping/tagging. Protocol-mandated rules (NO_EXPORT,
/// iBGP split horizon, local-pref only inside the AS) live in the speaker,
/// not here, so policy can never accidentally break them.
/// </summary>
public sealed class ExportPolicy
{
    public PrefixList Prefixes { get; set; } = PrefixList.PermitAll;
    public int PrependLocalAs { get; set; }
    public uint? SetMed { get; set; }
    public List<uint> AddCommunities { get; set; } = new();
    public bool StripCommunities { get; set; }

    public bool Permits(Ipv4Prefix prefix) => Prefixes.Permits(prefix);

    /// <summary>Mutates a copy of the attributes that is about to be advertised.</summary>
    public void Apply(PathAttributes attrs, uint localAs)
    {
        if (PrependLocalAs > 0)
        {
            var prepend = Enumerable.Repeat(localAs, PrependLocalAs).ToList();
            if (attrs.AsPath.Count > 0 && attrs.AsPath[0].Type == AsPathSegmentType.AsSequence)
                attrs.AsPath[0] = new AsPathSegment(
                    AsPathSegmentType.AsSequence, prepend.Concat(attrs.AsPath[0].Asns).ToList());
            else
                attrs.AsPath.Insert(0, new AsPathSegment(AsPathSegmentType.AsSequence, prepend));
        }
        if (SetMed is { } med) attrs.Med = med;
        if (StripCommunities) attrs.Communities.Clear();
        foreach (var community in AddCommunities)
            if (!attrs.Communities.Contains(community)) attrs.Communities.Add(community);
    }
}
