namespace BgpForge.Core;

/// <summary>
/// Strict RFC 4271 wire codec. Decoding rejects a bad marker, out-of-range
/// lengths, truncated fields, non-canonical prefixes (host bits set in the
/// encoded bytes), malformed AS_PATH segments and attribute length overruns,
/// always reporting the byte offset of the problem. Encoding is canonical:
/// attributes are emitted in type order with correct well-known flags.
/// </summary>
public static class Wire
{
    public const int HeaderLength = 19;
    public const int MaxMessageLength = 4096;

    /// <param name="fourOctetAs">
    /// Whether AS_PATH/AGGREGATOR ASNs use 4 octets. This is negotiated per
    /// session from the OPEN capabilities, so the codec takes it as a parameter
    /// instead of guessing.
    /// </param>
    public static byte[] Encode(BgpMessage message, bool fourOctetAs = true)
    {
        var body = new List<byte>();
        switch (message)
        {
            case OpenMessage open: EncodeOpen(open, body); break;
            case UpdateMessage update: EncodeUpdate(update, fourOctetAs, body); break;
            case NotificationMessage note:
                body.Add(note.ErrorCode);
                body.Add(note.ErrorSubcode);
                body.AddRange(note.Data);
                break;
            case KeepaliveMessage:
                break;
            default:
                throw new ArgumentException($"cannot encode {message.GetType().Name}", nameof(message));
        }

        var total = HeaderLength + body.Count;
        if (total > MaxMessageLength)
            throw new BgpWireException($"message of {total} bytes exceeds the 4096-byte limit", 16);

        var bytes = new byte[total];
        Array.Fill(bytes, (byte)0xFF, 0, 16);
        bytes[16] = (byte)(total >> 8);
        bytes[17] = (byte)total;
        bytes[18] = (byte)message.Type;
        body.CopyTo(bytes, HeaderLength);
        return bytes;
    }

    public static BgpMessage Decode(ReadOnlySpan<byte> bytes, bool fourOctetAs = true)
    {
        if (bytes.Length < HeaderLength)
            throw new BgpWireException($"message shorter than the 19-byte header ({bytes.Length} bytes)", bytes.Length);
        for (var i = 0; i < 16; i++)
            if (bytes[i] != 0xFF)
                throw new BgpWireException("bad marker: first 16 bytes must be all 0xFF", i);
        var length = (bytes[16] << 8) | bytes[17];
        if (length < HeaderLength || length > MaxMessageLength)
            throw new BgpWireException($"bad message length {length}", 16);
        if (length != bytes.Length)
            throw new BgpWireException($"length field says {length} bytes but {bytes.Length} were supplied", 16);

        var body = bytes[HeaderLength..];
        return (BgpMessageType)bytes[18] switch
        {
            BgpMessageType.Open => DecodeOpen(body),
            BgpMessageType.Update => DecodeUpdate(body, fourOctetAs),
            BgpMessageType.Notification => DecodeNotification(body),
            BgpMessageType.Keepalive => body.Length == 0
                ? new KeepaliveMessage()
                : throw new BgpWireException("KEEPALIVE must have no body", HeaderLength),
            var other => throw new BgpWireException($"unknown message type {(byte)other}", 18),
        };
    }

    // ---- OPEN -------------------------------------------------------------

    private static void EncodeOpen(OpenMessage open, List<byte> body)
    {
        body.Add(4); // version
        var wireAs = open.MyAs > 0xFFFF ? OpenMessage.AsTrans : (ushort)open.MyAs;
        body.Add((byte)(wireAs >> 8));
        body.Add((byte)wireAs);
        body.Add((byte)(open.HoldTimeSeconds >> 8));
        body.Add((byte)open.HoldTimeSeconds);
        WriteU32(body, open.RouterId);

        var caps = open.Capabilities.ToList();
        if (open.MyAs > 0xFFFF && caps.All(c => c.Code != Capability.FourOctetAs))
            caps.Add(new Capability(Capability.FourOctetAs, U32Bytes(open.MyAs)));

        var parameters = new List<byte>();
        if (caps.Count > 0)
        {
            var capBytes = new List<byte>();
            foreach (var cap in caps)
            {
                capBytes.Add(cap.Code);
                capBytes.Add((byte)cap.Value.Length);
                capBytes.AddRange(cap.Value);
            }
            parameters.Add(2); // parameter type: capabilities
            parameters.Add((byte)capBytes.Count);
            parameters.AddRange(capBytes);
        }
        if (parameters.Count > 255)
            throw new BgpWireException("optional parameters exceed 255 bytes", HeaderLength + 9);
        body.Add((byte)parameters.Count);
        body.AddRange(parameters);
    }

    private static OpenMessage DecodeOpen(ReadOnlySpan<byte> body)
    {
        const int at = HeaderLength;
        if (body.Length < 10)
            throw new BgpWireException("OPEN body shorter than 10 bytes", at + body.Length);
        if (body[0] != 4)
            throw new BgpWireException($"unsupported BGP version {body[0]}", at);
        uint myAs = (uint)((body[1] << 8) | body[2]);
        var holdTime = (ushort)((body[3] << 8) | body[4]);
        if (holdTime is 1 or 2)
            throw new BgpWireException($"hold time {holdTime}s is invalid (must be 0 or >= 3)", at + 3);
        var routerId = ReadU32(body, 5);
        if (routerId == 0 || routerId == 0xFFFF_FFFF)
            throw new BgpWireException("BGP identifier must not be 0.0.0.0 or 255.255.255.255", at + 5);

        var paramLength = body[9];
        if (body.Length != 10 + paramLength)
            throw new BgpWireException(
                $"optional-parameter length {paramLength} does not match body size {body.Length - 10}", at + 9);

        var capabilities = new List<Capability>();
        var pos = 10;
        while (pos < body.Length)
        {
            if (pos + 2 > body.Length)
                throw new BgpWireException("truncated optional parameter", at + pos);
            var paramType = body[pos];
            var paramLen = body[pos + 1];
            if (pos + 2 + paramLen > body.Length)
                throw new BgpWireException("optional parameter overruns the OPEN message", at + pos);
            if (paramType == 2)
            {
                var capPos = pos + 2;
                var capEnd = capPos + paramLen;
                while (capPos < capEnd)
                {
                    if (capPos + 2 > capEnd)
                        throw new BgpWireException("truncated capability", at + capPos);
                    var code = body[capPos];
                    var len = body[capPos + 1];
                    if (capPos + 2 + len > capEnd)
                        throw new BgpWireException("capability overruns its parameter", at + capPos);
                    capabilities.Add(new Capability(code, body.Slice(capPos + 2, len).ToArray()));
                    capPos += 2 + len;
                }
            }
            pos += 2 + paramLen;
        }

        // RFC 6793: the real AS may live in the 4-octet capability.
        var fourOctet = capabilities.FirstOrDefault(c => c.Code == Capability.FourOctetAs);
        if (fourOctet is { Value.Length: 4 })
            myAs = ReadU32(fourOctet.Value, 0);

        return new OpenMessage(myAs, holdTime, routerId, capabilities);
    }

    // ---- UPDATE -----------------------------------------------------------

    private static void EncodeUpdate(UpdateMessage update, bool fourOctetAs, List<byte> body)
    {
        var withdrawn = new List<byte>();
        foreach (var prefix in update.Withdrawn) WritePrefix(withdrawn, prefix);
        body.Add((byte)(withdrawn.Count >> 8));
        body.Add((byte)withdrawn.Count);
        body.AddRange(withdrawn);

        var attrs = new List<byte>();
        if (update.Attributes is { } a)
        {
            // Well-known mandatory: ORIGIN, AS_PATH, NEXT_HOP (flags 0x40).
            WriteAttribute(attrs, 0x40, 1, new[] { (byte)a.Origin });
            WriteAttribute(attrs, 0x40, 2, EncodeAsPath(a.AsPath, fourOctetAs));
            WriteAttribute(attrs, 0x40, 3, U32Bytes(a.NextHop));
            if (a.Med is { } med) WriteAttribute(attrs, 0x80, 4, U32Bytes(med));
            if (a.LocalPref is { } pref) WriteAttribute(attrs, 0x40, 5, U32Bytes(pref));
            if (a.AtomicAggregate) WriteAttribute(attrs, 0x40, 6, Array.Empty<byte>());
            if (a.Aggregator is { } agg)
            {
                var value = new List<byte>();
                if (fourOctetAs) WriteU32(value, agg.Asn);
                else { value.Add((byte)(agg.Asn >> 8)); value.Add((byte)agg.Asn); }
                WriteU32(value, agg.RouterId);
                WriteAttribute(attrs, 0xC0, 7, value.ToArray());
            }
            if (a.Communities.Count > 0)
            {
                var value = new List<byte>();
                foreach (var community in a.Communities) WriteU32(value, community);
                WriteAttribute(attrs, 0xC0, 8, value.ToArray());
            }
            foreach (var (flags, type, value) in a.Unknown.OrderBy(u => u.Type))
                WriteAttribute(attrs, flags, type, value);
        }
        body.Add((byte)(attrs.Count >> 8));
        body.Add((byte)attrs.Count);
        body.AddRange(attrs);

        foreach (var prefix in update.Nlri) WritePrefix(body, prefix);
    }

    private static UpdateMessage DecodeUpdate(ReadOnlySpan<byte> body, bool fourOctetAs)
    {
        const int at = HeaderLength;
        if (body.Length < 4)
            throw new BgpWireException("UPDATE body shorter than 4 bytes", at + body.Length);

        var withdrawnLength = (body[0] << 8) | body[1];
        if (2 + withdrawnLength + 2 > body.Length)
            throw new BgpWireException("withdrawn-routes length overruns the UPDATE", at);
        var withdrawn = ReadPrefixes(body.Slice(2, withdrawnLength), at + 2);

        var attrStart = 2 + withdrawnLength;
        var attrLength = (body[attrStart] << 8) | body[attrStart + 1];
        if (attrStart + 2 + attrLength > body.Length)
            throw new BgpWireException("path-attribute length overruns the UPDATE", at + attrStart);

        var attributes = attrLength == 0
            ? null
            : DecodeAttributes(body.Slice(attrStart + 2, attrLength), at + attrStart + 2, fourOctetAs);

        var nlriStart = attrStart + 2 + attrLength;
        var nlri = ReadPrefixes(body[nlriStart..], at + nlriStart);

        if (nlri.Count > 0 && attributes is null)
            throw new BgpWireException("UPDATE carries NLRI but no path attributes", at + attrStart);
        if (attributes is not null && nlri.Count == 0 && withdrawn.Count == 0)
            throw new BgpWireException("UPDATE carries attributes but neither NLRI nor withdrawals", at);

        return new UpdateMessage(withdrawn, attributes, nlri);
    }

    private static PathAttributes DecodeAttributes(ReadOnlySpan<byte> bytes, int at, bool fourOctetAs)
    {
        var attrs = new PathAttributes();
        var seen = new HashSet<byte>();
        var pos = 0;
        while (pos < bytes.Length)
        {
            if (pos + 3 > bytes.Length)
                throw new BgpWireException("truncated path attribute header", at + pos);
            var flags = bytes[pos];
            var type = bytes[pos + 1];
            int headerSize;
            int valueLength;
            if ((flags & 0x10) != 0) // extended length
            {
                if (pos + 4 > bytes.Length)
                    throw new BgpWireException("truncated extended-length attribute", at + pos);
                valueLength = (bytes[pos + 2] << 8) | bytes[pos + 3];
                headerSize = 4;
            }
            else
            {
                valueLength = bytes[pos + 2];
                headerSize = 3;
            }
            if (pos + headerSize + valueLength > bytes.Length)
                throw new BgpWireException($"attribute type {type} overruns the attribute list", at + pos);
            if (!seen.Add(type))
                throw new BgpWireException($"duplicate path attribute type {type}", at + pos);

            var value = bytes.Slice(pos + headerSize, valueLength);
            switch (type)
            {
                case 1:
                    Require(value, 1, type, at + pos);
                    if (value[0] > 2)
                        throw new BgpWireException($"invalid ORIGIN value {value[0]}", at + pos + headerSize);
                    attrs.Origin = (OriginType)value[0];
                    break;
                case 2:
                    attrs.AsPath = DecodeAsPath(value, at + pos + headerSize, fourOctetAs);
                    break;
                case 3:
                    Require(value, 4, type, at + pos);
                    attrs.NextHop = ReadU32(value, 0);
                    break;
                case 4:
                    Require(value, 4, type, at + pos);
                    attrs.Med = ReadU32(value, 0);
                    break;
                case 5:
                    Require(value, 4, type, at + pos);
                    attrs.LocalPref = ReadU32(value, 0);
                    break;
                case 6:
                    Require(value, 0, type, at + pos);
                    attrs.AtomicAggregate = true;
                    break;
                case 7:
                {
                    var asnSize = fourOctetAs ? 4 : 2;
                    Require(value, asnSize + 4, type, at + pos);
                    var asn = fourOctetAs ? ReadU32(value, 0) : (uint)((value[0] << 8) | value[1]);
                    attrs.Aggregator = (asn, ReadU32(value, asnSize));
                    break;
                }
                case 8:
                    if (valueLength == 0 || valueLength % 4 != 0)
                        throw new BgpWireException("COMMUNITY length must be a non-zero multiple of 4", at + pos);
                    for (var i = 0; i < valueLength; i += 4)
                        attrs.Communities.Add(ReadU32(value, i));
                    break;
                default:
                    attrs.Unknown.Add((flags, type, value.ToArray()));
                    break;
            }
            pos += headerSize + valueLength;
        }

        foreach (var (type, name) in new[] { ((byte)1, "ORIGIN"), ((byte)2, "AS_PATH"), ((byte)3, "NEXT_HOP") })
            if (!seen.Contains(type))
                throw new BgpWireException($"missing well-known mandatory attribute {name}", at);
        return attrs;
    }

    private static byte[] EncodeAsPath(IReadOnlyList<AsPathSegment> segments, bool fourOctetAs)
    {
        var bytes = new List<byte>();
        foreach (var segment in segments)
        {
            if (segment.Asns.Count > 255)
                throw new BgpWireException("AS_PATH segment holds more than 255 ASNs", 0);
            bytes.Add((byte)segment.Type);
            bytes.Add((byte)segment.Asns.Count);
            foreach (var asn in segment.Asns)
            {
                if (fourOctetAs) WriteU32(bytes, asn);
                else
                {
                    if (asn > 0xFFFF)
                        throw new BgpWireException(
                            $"ASN {asn} does not fit a 2-octet AS_PATH (peer lacks the 4-octet capability)", 0);
                    bytes.Add((byte)(asn >> 8));
                    bytes.Add((byte)asn);
                }
            }
        }
        return bytes.ToArray();
    }

    private static List<AsPathSegment> DecodeAsPath(ReadOnlySpan<byte> bytes, int at, bool fourOctetAs)
    {
        var asnSize = fourOctetAs ? 4 : 2;
        var segments = new List<AsPathSegment>();
        var pos = 0;
        while (pos < bytes.Length)
        {
            if (pos + 2 > bytes.Length)
                throw new BgpWireException("truncated AS_PATH segment header", at + pos);
            var type = bytes[pos];
            if (type is not (1 or 2))
                throw new BgpWireException($"invalid AS_PATH segment type {type}", at + pos);
            var count = bytes[pos + 1];
            if (pos + 2 + count * asnSize > bytes.Length)
                throw new BgpWireException("AS_PATH segment overruns the attribute", at + pos);
            var asns = new List<uint>(count);
            for (var i = 0; i < count; i++)
            {
                var offset = pos + 2 + i * asnSize;
                asns.Add(fourOctetAs
                    ? ReadU32(bytes, offset)
                    : (uint)((bytes[offset] << 8) | bytes[offset + 1]));
            }
            segments.Add(new AsPathSegment((AsPathSegmentType)type, asns));
            pos += 2 + count * asnSize;
        }
        return segments;
    }

    // ---- NOTIFICATION / prefixes / primitives -----------------------------

    private static NotificationMessage DecodeNotification(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
            throw new BgpWireException("NOTIFICATION body shorter than 2 bytes", HeaderLength + body.Length);
        return new NotificationMessage(body[0], body[1], body[2..].ToArray());
    }

    private static List<Ipv4Prefix> ReadPrefixes(ReadOnlySpan<byte> bytes, int at)
    {
        var prefixes = new List<Ipv4Prefix>();
        var pos = 0;
        while (pos < bytes.Length)
        {
            var length = bytes[pos];
            if (length > 32)
                throw new BgpWireException($"prefix length {length} exceeds 32", at + pos);
            var octets = (length + 7) / 8;
            if (pos + 1 + octets > bytes.Length)
                throw new BgpWireException("prefix overruns its field", at + pos);
            uint address = 0;
            for (var i = 0; i < octets; i++)
                address |= (uint)bytes[pos + 1 + i] << (24 - 8 * i);
            var prefix = Ipv4Prefix.Create(address, length);
            if (prefix.Network != address)
                throw new BgpWireException(
                    $"prefix {Ipv4Prefix.ToAddress(address)}/{length} has host bits set", at + pos);
            prefixes.Add(prefix);
            pos += 1 + octets;
        }
        return prefixes;
    }

    private static void WritePrefix(List<byte> bytes, Ipv4Prefix prefix)
    {
        bytes.Add((byte)prefix.Length);
        var octets = (prefix.Length + 7) / 8;
        for (var i = 0; i < octets; i++)
            bytes.Add((byte)(prefix.Network >> (24 - 8 * i)));
    }

    private static void WriteAttribute(List<byte> bytes, byte flags, byte type, byte[] value)
    {
        if (value.Length > 255)
        {
            bytes.Add((byte)(flags | 0x10));
            bytes.Add(type);
            bytes.Add((byte)(value.Length >> 8));
            bytes.Add((byte)value.Length);
        }
        else
        {
            bytes.Add(flags);
            bytes.Add(type);
            bytes.Add((byte)value.Length);
        }
        bytes.AddRange(value);
    }

    private static void Require(ReadOnlySpan<byte> value, int expected, byte type, int at)
    {
        if (value.Length != expected)
            throw new BgpWireException(
                $"attribute type {type} must be {expected} bytes, got {value.Length}", at);
    }

    internal static uint ReadU32(ReadOnlySpan<byte> bytes, int offset) =>
        (uint)(bytes[offset] << 24 | bytes[offset + 1] << 16 | bytes[offset + 2] << 8 | bytes[offset + 3]);

    internal static byte[] U32Bytes(uint value) =>
        new[] { (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value };

    private static void WriteU32(List<byte> bytes, uint value) => bytes.AddRange(U32Bytes(value));
}

/// <summary>
/// Frames a TCP byte stream into BGP messages. TCP may split one message
/// across reads or coalesce several into one read; <see cref="Feed"/> accepts
/// arbitrary chunks and returns every message that completed.
/// </summary>
public sealed class StreamDecoder(bool fourOctetAs = true)
{
    private readonly List<byte> _buffer = new();

    public int BufferedBytes => _buffer.Count;

    public IReadOnlyList<BgpMessage> Feed(ReadOnlySpan<byte> chunk)
    {
        foreach (var b in chunk) _buffer.Add(b);
        var messages = new List<BgpMessage>();
        while (_buffer.Count >= Wire.HeaderLength)
        {
            for (var i = 0; i < 16; i++)
                if (_buffer[i] != 0xFF)
                    throw new BgpWireException("bad marker in stream (connection not synchronized)", i);
            var length = (_buffer[16] << 8) | _buffer[17];
            if (length < Wire.HeaderLength || length > Wire.MaxMessageLength)
                throw new BgpWireException($"bad message length {length} in stream", 16);
            if (_buffer.Count < length) break;
            var frame = _buffer.GetRange(0, length).ToArray();
            _buffer.RemoveRange(0, length);
            messages.Add(Wire.Decode(frame, fourOctetAs));
        }
        return messages;
    }
}
