# BgpForge — BGP-4 Routing Engine & Wire Inspector

A zero-dependency C# implementation of the Border Gateway Protocol: the
RFC 4271 wire codec, the peer finite-state machine, Adj-RIB-In / Loc-RIB /
Adj-RIB-Out bookkeeping, the full best-path decision process, import/export
policy, and RFC 2439 route-flap damping. Speakers exchange real wire bytes
over a deterministic in-memory network, so a whole topology converges
synchronously — no sockets, no sleeps, no flaky tests.

## Why

BGP is the protocol that holds the internet together, and its interesting
behaviour is all in the details: why local-pref beats AS_PATH length, why MED
is only compared between paths from the same neighbouring AS, why iBGP needs
a full mesh (split horizon), and why a flapping route disappears from the
table even while it is still being advertised. BgpForge implements those
rules directly, with an explanation attached to every best-path decision.

## Quick start

```bash
dotnet run --project src/BgpForge.Cli -- demo
```

The demo builds a diamond topology (AS65001 originates `203.0.113.0/24`,
AS65004 can reach it via AS65002 or AS65003) and prints every speaker's
Loc-RIB with the reason each winning path won. A second prefix tagged
`NO_EXPORT` stops at the neighbouring ASes and never reaches the edge.

```bash
# Run your own topology from JSON (see samples/)
dotnet run --project src/BgpForge.Cli -- simulate samples/diamond.json
dotnet run --project src/BgpForge.Cli -- simulate samples/ibgp.json --json

# Inspect raw wire captures
dotnet run --project src/BgpForge.Cli -- encode-open --as 4200000001 --router-id 1.2.3.4
dotnet run --project src/BgpForge.Cli -- decode <hex>
dotnet run --project src/BgpForge.Cli -- check <hex>   # exit 0 = valid, 2 = malformed
```

## What's inside

| Area | Details |
| --- | --- |
| Wire codec (`Wire.cs`) | OPEN / UPDATE / NOTIFICATION / KEEPALIVE, strict validation with byte offsets: bad marker, length overruns, host bits in prefixes, malformed AS_PATH, missing well-known attributes. Unknown attributes round-trip verbatim. 4-octet ASNs via AS_TRANS + capability (RFC 6793); `--2byte-as` decodes legacy captures. `StreamDecoder` frames arbitrary TCP chunking. |
| Best path (`Rib.cs`) | Weight → local-pref → locally originated → AS_PATH length (AS_SET = 1 hop) → origin → MED (same neighbouring AS only) → eBGP over iBGP → IGP metric → oldest eBGP route → router-id → peer address. Every comparison reports which step decided. All candidate paths are retained, so withdrawing the best promotes the runner-up instantly. Longest-prefix-match lookup included. |
| Policy (`Policy.cs`) | Prefix-lists with `ge`/`le` ranges and first-match semantics, import local-pref/weight/community tagging, export AS_PATH prepending and MED setting, max-prefix-length guard. |
| Speaker (`Speaker.cs`) | RFC 4271 §8 FSM (Idle → Connect → OpenSent → OpenConfirm → Established), negotiated hold time, keepalives at hold/3, hold-timer expiry, bad-peer-AS / FSM-error / collision NOTIFICATIONs, AS-loop rejection, iBGP split horizon, local-pref confined to the AS, MED not propagated beyond the neighbour, `NO_EXPORT` / `NO_ADVERTISE` honoured, NLRI packing (prefixes sharing attributes share one UPDATE), Adj-RIB-Out diffing so only changes are sent. |
| Damping (`Damping.cs`) | RFC 2439 penalty with exponential half-life decay, suppress/reuse thresholds, max-penalty ceiling, all on an injected clock. |
| Scenarios (`Scenario.cs`) | JSON topologies with per-link import/export policy and an action script (originate / withdraw / stop-peer); text or JSON Loc-RIB report. |

## Design decisions

- **Bytes, not objects, between speakers.** Peers only ever exchange encoded
  BGP messages through a queue, so the codec, FSM and RIB are exercised
  exactly as they would be over TCP — and a bug in encoding cannot be hidden
  by shared object references.
- **Injected clock everywhere.** Hold timers, keepalives, damping decay and
  oldest-route tiebreaks all read time from a delegate, which makes timer
  behaviour deterministic under test.
- **Protocol rules live in the speaker, not in policy.** Split horizon,
  NO_EXPORT and local-pref stripping cannot be configured away by accident;
  policy only filters and tags.
- **Explainable decisions.** `BestPath.Compare` returns the deciding step, so
  the CLI can print `[best: higher local-pref (200 > 100)]` instead of a
  bare table.

## Scenario format

```json
{
  "speakers": [
    { "name": "origin", "as": 65001, "routerId": "1.1.1.1",
      "originate": ["203.0.113.0/24",
                    { "prefix": "198.51.100.0/24", "communities": ["NO_EXPORT"] }] },
    { "name": "edge", "as": 65004, "routerId": "4.4.4.4" }
  ],
  "links": [
    { "a": "origin", "b": "edge", "aAddress": "10.0.0.1", "bAddress": "10.0.0.2",
      "bImport": { "localPref": 200, "prefixes": ["permit 0.0.0.0/0 le 24"] },
      "aExport": { "prepend": 2, "med": 50 } }
  ],
  "actions": [
    { "withdraw": { "speaker": "origin", "prefix": "203.0.113.0/24" } }
  ]
}
```

Try removing the `border–core2` link from `samples/ibgp.json`: core2 stops
receiving the route entirely, because iBGP split horizon forbids core1 from
relaying it — the reason real iBGP needs a full mesh or route reflectors.

## Tests

```bash
dotnet test
```

48 xUnit tests cover the wire codec (round trips, AS_TRANS, malformed-input
rejection with offsets, stream framing), every best-path step including the
MED same-neighbour rule, prefix-list semantics, damping suppression and
recovery, and end-to-end speaker behaviour: establishment, propagation with
prepending, AS-loop rejection, iBGP local-pref and split horizon, NO_EXPORT,
hold-timer expiry, keepalive liveness, and teardown withdrawals.

## Scope

IPv4 unicast only; no route reflectors/confederations, no MRAI pacing, and
the transport is an in-memory queue (the speaker takes a byte-sink delegate
per peer, so wiring it to a real TCP socket is a few lines in an embedding
app). Aggregation and confederation path segments are rejected by the codec
rather than silently mishandled.

## License

MIT
