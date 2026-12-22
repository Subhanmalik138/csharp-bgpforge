namespace BgpForge.Core;

public enum PeerState
{
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

/// <summary>Static configuration for one neighbour.</summary>
public sealed class PeerConfig
{
    public required string Name { get; set; }
    public required uint RemoteAs { get; set; }
    public uint RemoteAddress { get; set; }
    public uint LocalAddress { get; set; }
    public ushort HoldTimeSeconds { get; set; } = 90;
    public bool NextHopSelf { get; set; } = true;
    public uint IgpMetric { get; set; }
    public ImportPolicy Import { get; set; } = new();
    public ExportPolicy Export { get; set; } = new();
}

public sealed class PeerSession
{
    internal PeerSession(PeerConfig config, Action<byte[]> send)
    {
        Config = config;
        SendRaw = send;
    }

    public PeerConfig Config { get; }
    public PeerState State { get; internal set; } = PeerState.Idle;
    public uint RemoteRouterId { get; internal set; }
    public ushort NegotiatedHoldTime { get; internal set; }
    public bool FourOctetAs { get; internal set; } = true;
    public DateTimeOffset LastReceived { get; internal set; }
    public DateTimeOffset LastSent { get; internal set; }
    public Dictionary<Ipv4Prefix, string> AdjRibOut { get; } = new();

    internal Action<byte[]> SendRaw { get; }
    internal List<byte> Inbox { get; } = new();
    internal bool OpenSent { get; set; }
}

public sealed class SpeakerStats
{
    public int UpdatesSent { get; internal set; }
    public int UpdatesReceived { get; internal set; }
    public int KeepalivesSent { get; internal set; }
    public int KeepalivesReceived { get; internal set; }
    public int NotificationsSent { get; internal set; }
    public int NotificationsReceived { get; internal set; }
    public int LoopRejected { get; internal set; }
    public int PolicyRejected { get; internal set; }
    public int SessionsEstablished { get; internal set; }
}

/// <summary>
/// One BGP speaker: peer finite-state machines (RFC 4271 §8), hold/keepalive
/// timers on an injected clock, Adj-RIB-In/Loc-RIB/Adj-RIB-Out bookkeeping and
/// the advertisement rules that keep iBGP loop-free (split horizon, local-pref
/// stays inside the AS, NO_EXPORT/NO_ADVERTISE honoured, AS-loop rejection).
/// Transport is a byte sink per peer, so the same engine runs over the
/// in-memory network in tests/demo or a real TCP socket in an embedding app.
/// </summary>
public sealed class BgpSpeaker
{
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<string, PeerSession> _peers = new();

    public BgpSpeaker(uint localAs, uint routerId, Func<DateTimeOffset>? clock = null)
    {
        if (localAs == 0) throw new ArgumentException("local AS must not be 0", nameof(localAs));
        if (routerId == 0) throw new ArgumentException("router-id must not be 0.0.0.0", nameof(routerId));
        LocalAs = localAs;
        RouterId = routerId;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public uint LocalAs { get; }
    public uint RouterId { get; }
    public Rib Rib { get; } = new();
    public SpeakerStats Stats { get; } = new();
    public List<string> Log { get; } = new();
    public DampingTable? Damping { get; set; }
    public IReadOnlyDictionary<string, PeerSession> Peers => _peers;

    private DateTimeOffset Now => _clock();

    public PeerKind KindOf(PeerConfig config) =>
        config.RemoteAs == LocalAs ? PeerKind.IBgp : PeerKind.EBgp;

    public PeerSession AddPeer(PeerConfig config, Action<byte[]> send)
    {
        if (_peers.ContainsKey(config.Name))
            throw new ArgumentException($"duplicate peer name '{config.Name}'");
        var session = new PeerSession(config, send);
        _peers[config.Name] = session;
        return session;
    }

    /// <summary>Idle → Connect → OpenSent: opens the session by sending our OPEN.</summary>
    public void StartPeer(string name)
    {
        var session = _peers[name];
        if (session.State != PeerState.Idle) return;
        Transition(session, PeerState.Connect);
        SendOpen(session);
        Transition(session, PeerState.OpenSent);
    }

    public void StopPeer(string name, bool notify = true)
    {
        var session = _peers[name];
        if (notify && session.State is PeerState.OpenConfirm or PeerState.Established)
            Send(session, new NotificationMessage(6, 2, Array.Empty<byte>())); // cease / admin shutdown
        Teardown(session, "administrative shutdown");
    }

    // ---- receiving --------------------------------------------------------

    /// <summary>Feeds raw bytes from a peer; complete messages are dispatched in order.</summary>
    public void Receive(string peerName, ReadOnlySpan<byte> chunk)
    {
        var session = _peers[peerName];
        foreach (var b in chunk) session.Inbox.Add(b);

        while (session.Inbox.Count >= Wire.HeaderLength)
        {
            var length = (session.Inbox[16] << 8) | session.Inbox[17];
            if (length < Wire.HeaderLength || length > Wire.MaxMessageLength)
            {
                Send(session, new NotificationMessage(1, 2, Array.Empty<byte>()));
                Teardown(session, $"bad message length {length}");
                return;
            }
            if (session.Inbox.Count < length) return;
            var frame = session.Inbox.GetRange(0, length).ToArray();
            session.Inbox.RemoveRange(0, length);

            BgpMessage message;
            try
            {
                message = Wire.Decode(frame, session.FourOctetAs);
            }
            catch (BgpWireException ex)
            {
                Log.Add($"{Now:HH:mm:ss} {peerName}: malformed message ({ex.Message}), resetting session");
                Send(session, new NotificationMessage(3, 1, Array.Empty<byte>()));
                Teardown(session, "malformed message");
                return;
            }
            session.LastReceived = Now;
            Handle(session, message);
            if (session.State == PeerState.Idle) return; // torn down while handling
        }
    }

    private void Handle(PeerSession session, BgpMessage message)
    {
        switch (message)
        {
            case OpenMessage open: HandleOpen(session, open); break;
            case KeepaliveMessage:
                Stats.KeepalivesReceived++;
                if (session.State == PeerState.OpenConfirm)
                {
                    Transition(session, PeerState.Established);
                    Stats.SessionsEstablished++;
                    AdvertiseAll(session);
                }
                else if (session.State != PeerState.Established)
                {
                    FsmError(session, "KEEPALIVE before OPEN completed");
                }
                break;
            case UpdateMessage update:
                if (session.State != PeerState.Established)
                {
                    FsmError(session, "UPDATE before session established");
                    return;
                }
                Stats.UpdatesReceived++;
                HandleUpdate(session, update);
                break;
            case NotificationMessage note:
                Stats.NotificationsReceived++;
                Log.Add($"{Now:HH:mm:ss} {session.Config.Name}: NOTIFICATION {note.Describe()}");
                Teardown(session, $"peer sent NOTIFICATION ({note.Describe()})");
                break;
        }
    }

    private void HandleOpen(PeerSession session, OpenMessage open)
    {
        if (session.State == PeerState.Established)
        {
            // A second OPEN on an established session is a connection collision.
            Send(session, new NotificationMessage(6, 7, Array.Empty<byte>()));
            Teardown(session, "connection collision: OPEN on established session");
            return;
        }
        if (open.MyAs != session.Config.RemoteAs)
        {
            Send(session, new NotificationMessage(2, 2, Wire.U32Bytes(open.MyAs)));
            Teardown(session, $"bad peer AS: expected {session.Config.RemoteAs}, got {open.MyAs}");
            return;
        }
        if (open.RouterId == RouterId)
        {
            Send(session, new NotificationMessage(2, 3, Wire.U32Bytes(open.RouterId)));
            Teardown(session, "peer router-id equals our own");
            return;
        }

        session.RemoteRouterId = open.RouterId;
        session.FourOctetAs = open.SupportsFourOctetAs;
        session.NegotiatedHoldTime = Math.Min(session.Config.HoldTimeSeconds, open.HoldTimeSeconds);

        if (!session.OpenSent) SendOpen(session); // passive side: answer with our OPEN
        Send(session, new KeepaliveMessage());
        Transition(session, PeerState.OpenConfirm);
    }

    private void HandleUpdate(PeerSession session, UpdateMessage update)
    {
        var kind = KindOf(session.Config);
        var changed = false;

        foreach (var prefix in update.Withdrawn)
        {
            if (Rib.Withdraw(session.Config.Name, prefix) is not null)
            {
                Damping?.RecordFlap(prefix, session.Config.Name, Now);
                changed = true;
            }
        }

        if (update.Attributes is { } attrs)
        {
            foreach (var prefix in update.Nlri)
            {
                if (attrs.PathContains(LocalAs))
                {
                    // AS-loop: our own AS is already in the path. Treat as an
                    // implicit withdrawal of any earlier advertisement.
                    Stats.LoopRejected++;
                    if (Rib.Withdraw(session.Config.Name, prefix) is not null) changed = true;
                    continue;
                }
                if (attrs.NextHop == 0)
                {
                    Stats.PolicyRejected++;
                    continue;
                }

                var route = new Route(
                    prefix, attrs.Clone(), session.Config.Name, kind,
                    session.RemoteRouterId, session.Config.RemoteAddress,
                    IgpMetric: session.Config.IgpMetric, ReceivedAt: Now);
                var accepted = session.Config.Import.Apply(route);
                if (accepted is null)
                {
                    Stats.PolicyRejected++;
                    if (Rib.Withdraw(session.Config.Name, prefix) is not null) changed = true;
                    continue;
                }

                var previous = Rib.AdjRibIn.TryGetValue(session.Config.Name, out var table) &&
                               table.TryGetValue(prefix, out var old) ? old : null;
                if (previous is not null && Signature(previous.Attributes) != Signature(accepted.Attributes))
                    Damping?.RecordFlap(prefix, session.Config.Name, Now); // attribute churn is a flap
                Rib.AddRoute(accepted);
                changed = true;
            }
        }

        if (changed) AdvertiseAll();
    }

    // ---- originating ------------------------------------------------------

    public void Originate(Ipv4Prefix prefix, OriginType origin = OriginType.Igp,
        IEnumerable<uint>? communities = null, uint? med = null)
    {
        var attrs = new PathAttributes
        {
            Origin = origin,
            NextHop = RouterId,
            LocalPref = 100,
            Med = med,
            Communities = communities?.ToList() ?? new List<uint>(),
        };
        Rib.AddRoute(new Route(prefix, attrs, "local", PeerKind.Local, RouterId, RouterId, ReceivedAt: Now));
        AdvertiseAll();
    }

    public void WithdrawOriginated(Ipv4Prefix prefix)
    {
        if (Rib.WithdrawLocal(prefix)) AdvertiseAll();
    }

    // ---- advertisement ----------------------------------------------------

    private bool Eligible(Route route) =>
        Damping is null || route.IsLocal ||
        !Damping.IsSuppressed(route.Prefix, route.PeerName, Now);

    /// <summary>Recomputes Adj-RIB-Out for every established peer and sends only the diff.</summary>
    public void AdvertiseAll()
    {
        foreach (var session in _peers.Values)
            if (session.State == PeerState.Established)
                AdvertiseAll(session);
    }

    private void AdvertiseAll(PeerSession session)
    {
        var kind = KindOf(session.Config);
        var desired = new Dictionary<Ipv4Prefix, PathAttributes>();

        foreach (var prefix in Rib.AllPrefixes)
        {
            var best = Rib.Best(prefix, Eligible);
            if (best is null) continue;
            if (best.PeerName == session.Config.Name) continue;              // never send a route back
            if (best.Source == PeerKind.IBgp && kind == PeerKind.IBgp) continue; // iBGP split horizon
            if (best.Attributes.Communities.Contains(Communities.NoAdvertise)) continue;
            // NO_EXPORT blocks re-advertisement outside the AS; the originator
            // still announces it to its eBGP neighbours, who then stop there.
            if (kind == PeerKind.EBgp && !best.IsLocal &&
                best.Attributes.Communities.Contains(Communities.NoExport)) continue;
            if (!session.Config.Export.Permits(prefix)) continue;

            var attrs = best.Attributes.Clone();
            session.Config.Export.Apply(attrs, LocalAs);
            if (kind == PeerKind.EBgp)
            {
                PrependLocalAs(attrs);
                attrs.NextHop = session.Config.LocalAddress;
                attrs.LocalPref = null; // local-pref never leaves the AS
                if (session.Config.Export.SetMed is null && !best.IsLocal)
                    attrs.Med = null;   // MED does not propagate beyond the neighbouring AS
            }
            else
            {
                attrs.LocalPref = best.LocalPref;
                if (session.Config.NextHopSelf || best.IsLocal)
                    attrs.NextHop = session.Config.LocalAddress;
            }
            desired[prefix] = attrs;
        }

        var withdrawals = session.AdjRibOut.Keys.Where(p => !desired.ContainsKey(p)).ToList();
        var changed = desired
            .Where(kv => !session.AdjRibOut.TryGetValue(kv.Key, out var sig) || sig != Signature(kv.Value))
            .ToList();

        if (withdrawals.Count > 0)
        {
            Send(session, new UpdateMessage(withdrawals, null, Array.Empty<Ipv4Prefix>()));
            foreach (var prefix in withdrawals) session.AdjRibOut.Remove(prefix);
        }

        // Group prefixes that share identical attributes into one UPDATE,
        // exactly like a real speaker packing NLRI.
        foreach (var group in changed.GroupBy(kv => Signature(kv.Value)))
        {
            var prefixes = group.Select(kv => kv.Key).ToList();
            Send(session, new UpdateMessage(Array.Empty<Ipv4Prefix>(), group.First().Value, prefixes));
            foreach (var prefix in prefixes) session.AdjRibOut[prefix] = group.Key;
        }
    }

    private void PrependLocalAs(PathAttributes attrs)
    {
        if (attrs.AsPath.Count > 0 && attrs.AsPath[0].Type == AsPathSegmentType.AsSequence)
            attrs.AsPath[0] = new AsPathSegment(
                AsPathSegmentType.AsSequence,
                new[] { LocalAs }.Concat(attrs.AsPath[0].Asns).ToList());
        else
            attrs.AsPath.Insert(0, new AsPathSegment(AsPathSegmentType.AsSequence, new[] { LocalAs }));
    }

    internal static string Signature(PathAttributes a) =>
        $"{a.Origin}|{a.AsPathString}|{a.NextHop}|{a.Med}|{a.LocalPref}|" +
        $"{string.Join(",", a.Communities.OrderBy(c => c))}|{a.AtomicAggregate}";

    // ---- timers -----------------------------------------------------------

    /// <summary>
    /// Drives hold/keepalive timers. Call periodically (or after advancing a
    /// fake clock): expired hold timers reset the session and withdraw its
    /// routes; idle established sessions get a KEEPALIVE every hold/3.
    /// </summary>
    public void Tick()
    {
        foreach (var session in _peers.Values.ToList())
        {
            if (session.State is not (PeerState.OpenConfirm or PeerState.Established)) continue;
            var hold = session.NegotiatedHoldTime;
            if (hold > 0 && Now - session.LastReceived > TimeSpan.FromSeconds(hold))
            {
                Send(session, new NotificationMessage(4, 0, Array.Empty<byte>()));
                Teardown(session, $"hold timer expired ({hold}s without a message)");
                continue;
            }
            var keepaliveInterval = hold == 0 ? 30 : Math.Max(1, hold / 3);
            if (Now - session.LastSent >= TimeSpan.FromSeconds(keepaliveInterval))
                Send(session, new KeepaliveMessage());
        }
    }

    // ---- plumbing ---------------------------------------------------------

    private void SendOpen(PeerSession session)
    {
        var caps = new List<Capability>
        {
            new(Capability.Multiprotocol, new byte[] { 0, 1, 0, 1 }), // IPv4 unicast
            new(Capability.RouteRefresh, Array.Empty<byte>()),
            new(Capability.FourOctetAs, Wire.U32Bytes(LocalAs)),
        };
        Send(session, new OpenMessage(LocalAs, session.Config.HoldTimeSeconds, RouterId, caps));
        session.OpenSent = true;
    }

    private void Send(PeerSession session, BgpMessage message)
    {
        var bytes = Wire.Encode(message, session.FourOctetAs);
        session.LastSent = Now;
        switch (message)
        {
            case UpdateMessage: Stats.UpdatesSent++; break;
            case KeepaliveMessage: Stats.KeepalivesSent++; break;
            case NotificationMessage: Stats.NotificationsSent++; break;
        }
        session.SendRaw(bytes);
    }

    private void FsmError(PeerSession session, string detail)
    {
        Send(session, new NotificationMessage(5, 0, Array.Empty<byte>()));
        Teardown(session, $"FSM error: {detail}");
    }

    private void Teardown(PeerSession session, string reason)
    {
        var wasEstablished = session.State == PeerState.Established;
        session.Inbox.Clear();
        session.AdjRibOut.Clear();
        session.OpenSent = false;
        var affected = Rib.ClearPeer(session.Config.Name);
        Transition(session, PeerState.Idle);
        Log.Add($"{Now:HH:mm:ss} {session.Config.Name}: session down ({reason}); " +
                $"{affected.Count} route(s) withdrawn");
        if (wasEstablished && affected.Count > 0) AdvertiseAll();
    }

    private void Transition(PeerSession session, PeerState next)
    {
        if (session.State == next) return;
        Log.Add($"{Now:HH:mm:ss} {session.Config.Name}: {session.State} -> {next}");
        session.State = next;
    }
}

/// <summary>
/// A deterministic in-memory network: speakers exchange real wire bytes
/// through a queue that <see cref="Pump"/> drains, so a whole topology
/// converges synchronously in tests and demos without sockets or sleeps.
/// </summary>
public sealed class BgpNetwork
{
    private readonly Queue<(BgpSpeaker Target, string PeerName, byte[] Bytes)> _queue = new();

    public int Pending => _queue.Count;

    public void Link(BgpSpeaker a, PeerConfig configForA, BgpSpeaker b, PeerConfig configForB)
    {
        a.AddPeer(configForA, bytes => _queue.Enqueue((b, configForB.Name, bytes)));
        b.AddPeer(configForB, bytes => _queue.Enqueue((a, configForA.Name, bytes)));
    }

    /// <returns>Number of messages delivered.</returns>
    public int Pump(int maxMessages = 10_000)
    {
        var delivered = 0;
        while (_queue.Count > 0)
        {
            if (++delivered > maxMessages)
                throw new InvalidOperationException(
                    $"network did not converge after {maxMessages} messages (route oscillation?)");
            var (target, peerName, bytes) = _queue.Dequeue();
            target.Receive(peerName, bytes);
        }
        return delivered;
    }
}
