using System.Buffers.Binary;
using System.Text;
using System.Threading.Channels;
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Protocol.Packets;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Connections;

public class ConnectionFramingTests
{
    private static readonly TimeSpan Timeout = TestEnvironment.Timeout;

    private static byte[] Header(int length)
    {
        byte[] header = new byte[PacketSerializer.LENGTH_SIZE];
        BinaryPrimitives.WriteInt32BigEndian(header, length);
        return header;
    }

    private static (PacketRouter Router, ChannelReader<string> Messages) CreateCollector()
    {
        Channel<string> messages = Channel.CreateUnbounded<string>();
        PacketRouter router = new(exception => messages.Writer.TryComplete(exception));
        router.Subscribe<TextMessagePacket>(packet => { messages.Writer.TryWrite(packet.Message); });

        return (router, messages.Reader);
    }

    [Fact]
    public async Task Receive_ReassemblesFragmentedFrame()
    {
        await using RawPeer peer = await RawPeer.CreateAsync();
        (PacketRouter router, ChannelReader<string> messages) = CreateCollector();
        _ = peer.Connection.RunAsync(router);
        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(new TextMessagePacket("fragmented"));

        for (int i = 0; i < frame.Length; i++)
        {
            await peer.Stream.WriteAsync(frame.Slice(i, 1));
            await peer.Stream.FlushAsync();
        }

        Assert.Equal("fragmented", await messages.ReadAsync().AsTask().WaitAsync(Timeout));
    }

    [Fact]
    public async Task Receive_SplitsFramesSentTogether()
    {
        await using RawPeer peer = await RawPeer.CreateAsync();
        (PacketRouter? router, ChannelReader<string>? messages) = CreateCollector();
        _ = peer.Connection.RunAsync(router);
        byte[] frames =
        [
            .. PacketSerializer.Serialize(new TextMessagePacket("one")).Span,
            .. PacketSerializer.Serialize(new TextMessagePacket("two")).Span,
        ];

        await peer.Stream.WriteAsync(frames);

        Assert.Equal("one", await messages.ReadAsync().AsTask().WaitAsync(Timeout));
        Assert.Equal("two", await messages.ReadAsync().AsTask().WaitAsync(Timeout));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(PacketSerializer.MAX_PAYLOAD_SIZE + 1)]
    [InlineData(int.MaxValue)]
    public async Task Receive_InvalidLength_ThrowsAndCloses(int length)
    {
        await using RawPeer peer = await RawPeer.CreateAsync();
        Task loop = peer.Connection.RunAsync(new PacketRouter(_ => { }));

        await peer.Stream.WriteAsync(Header(length));

        await Assert.ThrowsAsync<PacketProtocolException>(() => loop.WaitAsync(Timeout));
        Assert.False(peer.Connection.IsConnected);
    }

    [Fact]
    public async Task Receive_InvalidPayload_ThrowsAndCloses()
    {
        await using RawPeer peer = await RawPeer.CreateAsync();
        Task loop = peer.Connection.RunAsync(new PacketRouter(_ => { }));
        byte[] payload = Encoding.UTF8.GetBytes("garbage");
        byte[] frame = [.. Header(payload.Length), .. payload];

        await peer.Stream.WriteAsync(frame);

        await Assert.ThrowsAsync<PacketProtocolException>(() => loop.WaitAsync(Timeout));
        Assert.False(peer.Connection.IsConnected);
    }

    [Fact]
    public async Task Receive_ConnectionLostWithinFrame_Throws()
    {
        await using RawPeer peer = await RawPeer.CreateAsync();
        Task loop = peer.Connection.RunAsync(new PacketRouter(_ => { }));
        byte[] partial = [.. Header(100), 1, 2, 3];

        await peer.Stream.WriteAsync(partial);
        await peer.Stream.FlushAsync();
        peer.Abort();

        await Assert.ThrowsAnyAsync<IOException>(() => loop.WaitAsync(Timeout));
        Assert.False(peer.Connection.IsConnected);
    }
}
