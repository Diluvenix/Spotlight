using System.Buffers.Binary;
using System.Text;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Protocol.Packets;

namespace Spotlight.Networking.Tests.Protocol;

public class PacketSerializerTests
{
    private sealed record UnregisteredPacket : IPacket;

    private const int HEADER_SIZE = PacketSerializer.LENGTH_SIZE;

    [Theory]
    [InlineData("")]
    [InlineData("Hallo")]
    [InlineData("Umlaute äöü, Emoji 🎉, \"Anführung\"\n")]
    public void SerializeAndDeserialize_RoundTripsMessage(string message)
    {
        TextMessagePacket expected = new(message);

        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(expected);

        Assert.Equal(expected, PacketSerializer.Deserialize(frame.Span[HEADER_SIZE..]));
    }

    [Fact]
    public void Serialize_WritesBigEndianPayloadLength()
    {
        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(new TextMessagePacket("test"));

        Assert.Equal(frame.Length - HEADER_SIZE, BinaryPrimitives.ReadInt32BigEndian(frame.Span));
    }

    [Fact]
    public void Serialize_WritesStablePacketId()
    {
        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(new TextMessagePacket("test"));

        Assert.StartsWith("{\"$type\":16,", Encoding.UTF8.GetString(frame.Span[HEADER_SIZE..]));
    }

    [Fact]
    public void Serialize_AcceptsPayloadOfMaximumSize()
    {
        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(CreatePacketWithPayloadSize(
            PacketSerializer.MAX_PAYLOAD_SIZE));

        Assert.Equal(PacketSerializer.MAX_PAYLOAD_SIZE + HEADER_SIZE, frame.Length);
    }

    [Fact]
    public void Serialize_RejectsPayloadAboveMaximumSize()
    {
        TextMessagePacket packet = CreatePacketWithPayloadSize(PacketSerializer.MAX_PAYLOAD_SIZE + 1);

        Assert.Throws<PacketProtocolException>(() => PacketSerializer.Serialize(packet));
    }

    [Fact]
    public void Serialize_RejectsNull()
        => Assert.Throws<ArgumentNullException>(() => PacketSerializer.Serialize(null!));

    [Fact]
    public void Serialize_RejectsUnregisteredPacket()
        => Assert.Throws<NotSupportedException>(() => PacketSerializer.Serialize(new UnregisteredPacket()));

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("{\"Message\":\"no id\"}")]
    [InlineData("{\"$type\":0,\"Message\":\"unknown id\"}")]
    [InlineData("{\"$type\":16}")]
    [InlineData("{\"$type\":16,\"Message\":null}")]
    [InlineData("{\"$type\":16,\"Message\":5}")]
    [InlineData("{\"$type\":16,\"Message\":\"x\"}trailing")]
    public void Deserialize_RejectsInvalidPayload(string json)
        => Assert.Throws<PacketProtocolException>(
            () => PacketSerializer.Deserialize(Encoding.UTF8.GetBytes(json)));

    private static TextMessagePacket CreatePacketWithPayloadSize(int size)
    {
        int overhead = PacketSerializer.Serialize(new TextMessagePacket("")).Length - HEADER_SIZE;

        return new TextMessagePacket(new string('a', size - overhead));
    }
}
