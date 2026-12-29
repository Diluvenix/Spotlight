using System.Buffers.Binary;
using System.Text.Json;

namespace Spotlight.Networking.Protocol;

internal static class PacketSerializer
{
    internal const int LENGTH_SIZE = sizeof(Int32);
    internal const int MAX_PAYLOAD_SIZE = 1024 * 1024;

    private static readonly JsonSerializerOptions jsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    internal static ReadOnlyMemory<byte> Serialize(IPacket packet)
    {
        ArgumentNullException.ThrowIfNull(packet);

        using MemoryStream stream = new(capacity: 256);
        stream.Position = LENGTH_SIZE;

        JsonSerializer.Serialize(stream, packet, jsonOptions);

        int length = (int)stream.Length - LENGTH_SIZE;
        if (length > MAX_PAYLOAD_SIZE)
            throw new PacketProtocolException($"Packet is too large: {length} bytes.");

        byte[] buffer = stream.GetBuffer();
        BinaryPrimitives.WriteInt32BigEndian(buffer, length);

        return buffer.AsMemory(0, LENGTH_SIZE + length);
    }

    internal static IPacket Deserialize(ReadOnlySpan<byte> payload)
    {
        try
        {
            return JsonSerializer.Deserialize<IPacket>(payload, jsonOptions)
                ?? throw new PacketProtocolException("Packet is null.");
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            throw new PacketProtocolException("Could not deserialize the packet.", exception);
        }
    }
}
