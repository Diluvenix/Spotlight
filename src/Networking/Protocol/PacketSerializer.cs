using System.Buffers.Binary;
using System.Text.Json;

namespace Spotlight.Networking.Protocol
{
    internal static class PacketSerializer
    {
        private const int PACKET_ID_SIZE = sizeof(UInt16);
        private const int LENGTH_SIZE = sizeof(UInt32);
        private const int HEADER_SIZE = PACKET_ID_SIZE + LENGTH_SIZE;

        private static readonly JsonSerializerOptions jsonOptions = new()
        {
            PropertyNameCaseInsensitive = false,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
        };

        internal static ReadOnlyMemory<byte> SerializeFrame(IPacket packet)
        {
            ArgumentNullException.ThrowIfNull(packet);

            UInt16 packetId = PacketRegistry.GetId(packet.GetType());

            using MemoryStream stream = new(capacity: 256);
            stream.Position = HEADER_SIZE;

            JsonSerializer.Serialize(stream, packet, packet.GetType(), jsonOptions);

            int frameLength = (int)stream.Length;
            byte[] buffer = stream.GetBuffer();

            BinaryPrimitives.WriteUInt32BigEndian(buffer, (UInt32)(frameLength - LENGTH_SIZE));
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(LENGTH_SIZE), packetId);

            return buffer.AsMemory(0, frameLength);
        }

        internal static IPacket Deserialize(ReadOnlyMemory<byte> payload)
        {
            if (payload.Length < PACKET_ID_SIZE)
                throw new PacketProtocolException("Packet payload is too short to contain a packet ID.");

            UInt16 packetId = BinaryPrimitives.ReadUInt16BigEndian(payload.Span[..PACKET_ID_SIZE]);

            Type packetType = PacketRegistry.GetPacketType(packetId);

            ReadOnlySpan<byte> packetData = payload.Span[PACKET_ID_SIZE..];

            if (packetData.IsEmpty)
                throw new PacketProtocolException($"Packet {packetId} contains no serialized data.");

            try
            {
                object? result = JsonSerializer.Deserialize(
                    packetData, packetType, jsonOptions
                );

                if (result is not IPacket packet)
                    throw new PacketProtocolException($"Deserialization of packet {packetId} returned an invalid result.");

                return packet;
            }
            catch (JsonException exception)
            {
                throw new PacketProtocolException(
                    $"Could not deserialize packet {packetId}.",
                    exception
                );
            }
        }
    }
}