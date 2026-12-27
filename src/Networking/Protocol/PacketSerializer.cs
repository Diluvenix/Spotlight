using System.Buffers.Binary;
using System.Text.Json;

namespace Spotlight.Networking.Protocol
{
    internal static class PacketSerializer
    {
        private const int PACKET_ID_SIZE = sizeof(UInt16);

        private static readonly JsonSerializerOptions jsonOptions = new()
        {
            PropertyNameCaseInsensitive = false,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
        };

        internal static byte[] Serialize(IPacket packet)
        {
            ArgumentNullException.ThrowIfNull(packet);

            UInt16 packetId = PacketRegistry.GetId(packet.GetType());

            byte[] packetData = JsonSerializer.SerializeToUtf8Bytes(
                packet, packet.GetType(), jsonOptions
            );

            byte[] payload = new byte[PACKET_ID_SIZE + packetData.Length];

            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(0, PACKET_ID_SIZE), packetId);

            packetData.CopyTo(payload.AsSpan(PACKET_ID_SIZE));

            return payload;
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