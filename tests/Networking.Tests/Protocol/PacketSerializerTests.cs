using System.Buffers.Binary;
using System.Text;
using Spotlight.Networking.Protocol;
using static Spotlight.Networking.Tests.Protocol.PacketRegistryTests;

namespace Spotlight.Networking.Tests.Protocol
{
    public sealed class PacketSerializerTests
    {
        [Fact]
        public void Serialize_WritesPacketIdAsBigEndian()
        {
            byte[] payload = PacketSerializer.Serialize(
                new FirstTestPacket("Hello")
            );

            ushort packetId = BinaryPrimitives.ReadUInt16BigEndian(
                payload.AsSpan(0, 2)
            );

            Assert.Equal(1, packetId);
        }

        [Fact]
        public void Serialize_WritesJsonAfterPacketId()
        {
            byte[] payload = PacketSerializer.Serialize(
                new FirstTestPacket("Hello")
            );

            string json = Encoding.UTF8.GetString(payload, 2, payload.Length - 2);

            Assert.Equal("""{"Message":"Hello"}""", json);
        }

        [Fact]
        public void Serialize_Deserialize_RoundTripsPacket()
        {
            var expected = new FirstTestPacket("Hello Spotlight!");

            byte[] payload = PacketSerializer.Serialize(expected);

            IPacket actual = PacketSerializer.Deserialize(payload);

            Assert.Equal(expected, actual);
        }

        [Fact]
        public void Serialize_Deserialize_SupportsDifferentPacketTypes()
        {
            var expected = new SecondTestPacket(42);

            byte[] payload = PacketSerializer.Serialize(expected);

            IPacket actual = PacketSerializer.Deserialize(payload);

            Assert.Equal(expected, actual);
        }

        [Fact]
        public void Deserialize_WithUnknownPacketId_ThrowsProtocolException()
        {
            byte[] payload = [0x00, 0x00, (byte)'{', (byte)'}'];

            Assert.Throws<PacketProtocolException>(
                () => PacketSerializer.Deserialize(payload)
            );
        }

        [Fact]
        public void Deserialize_WithPayloadShorterThanPacketId_ThrowsProtocolException()
        {
            byte[] payload = [0x01];

            Assert.Throws<PacketProtocolException>(
                () => PacketSerializer.Deserialize(payload)
            );
        }

        [Fact]
        public void Deserialize_WithEmptyPayload_ThrowsProtocolException()
        {
            Assert.Throws<PacketProtocolException>(
                () => PacketSerializer.Deserialize(Array.Empty<byte>())
            );
        }

        [Fact]
        public void Deserialize_WithInvalidJson_ThrowsProtocolException()
        {
            byte[] payload =
            [
                0x00, 0x01,
                (byte)'{',
                (byte)'i',
                (byte)'n',
                (byte)'v',
                (byte)'a',
                (byte)'l',
                (byte)'i',
                (byte)'d',
                (byte)'}'
            ];

            Assert.Throws<PacketProtocolException>(
                () => PacketSerializer.Deserialize(payload)
            );
        }

        [Fact]
        public void Deserialize_WithJsonNull_ThrowsProtocolException()
        {
            byte[] payload =
            [
                0x00, 0x01,
                (byte)'n',
                (byte)'u',
                (byte)'l',
                (byte)'l'
            ];

            Assert.Throws<PacketProtocolException>(
                () => PacketSerializer.Deserialize(payload)
            );
        }
    }
}
