using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Spotlight.Networking.Connections;
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol.Packets;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Connections;

public class ConnectionTests
{
    private static readonly TimeSpan timeout = TestEnvironment.Timeout;

    private static (PacketRouter Router, ChannelReader<string> Messages) CreateCollector()
    {
        Channel<string> messages = Channel.CreateUnbounded<string>();
        PacketRouter router = new(exception => messages.Writer.TryComplete(exception));
        router.Subscribe<TextMessagePacket>(packet => { messages.Writer.TryWrite(packet.Message); });

        return (router, messages.Reader);
    }

    private static ValueTask<string> ReadAsync(ChannelReader<string> messages)
        => new(messages.ReadAsync().AsTask().WaitAsync(timeout));

    [Fact]
    public async Task SendAsync_DeliversPacketsInBothDirections()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        (PacketRouter? Router, ChannelReader<string>? Messages) = CreateCollector();
        (PacketRouter Router, ChannelReader<string> Messages) server = CreateCollector();
        _ = pair.Client.RunAsync(Router);
        _ = pair.Server.RunAsync(server.Router);

        await pair.Client.SendAsync(new TextMessagePacket("ping"));
        await pair.Server.SendAsync(new TextMessagePacket("pong"));

        Assert.Equal("ping", await ReadAsync(server.Messages));
        Assert.Equal("pong", await ReadAsync(Messages));
    }

    [Fact]
    public async Task SendAsync_PreservesOrderAndLargePackets()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        (PacketRouter? Router, ChannelReader<string>? Messages) = CreateCollector();
        _ = pair.Server.RunAsync(Router);
        string[] expected = ["first", new string('x', 500_000), "last"];

        foreach (string message in expected)
            await pair.Client.SendAsync(new TextMessagePacket(message)).WaitAsync(timeout);

        foreach (string message in expected)
            Assert.Equal(message, await ReadAsync(Messages));
    }

    [Fact]
    public async Task SendAsync_ConcurrentCalls_DoNotMixFrames()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        (PacketRouter? Router, ChannelReader<string>? Messages) = CreateCollector();
        _ = pair.Server.RunAsync(Router);
        string[] expected = [.. Enumerable.Range(0, 50).Select(i => $"{i:D2}-{new string('x', 20_000)}")];

        await Task.WhenAll(expected.Select(message => pair.Client.SendAsync(new TextMessagePacket(message))))
            .WaitAsync(timeout);

        List<string> received = [];
        foreach (string _ in expected)
            received.Add(await ReadAsync(Messages));

        Assert.Equal(expected, received.Order());
    }

    [Fact]
    public async Task RunAsync_HandlerCanReplyOnSameConnection()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        (PacketRouter? Router, ChannelReader<string>? Messages) = CreateCollector();
        PacketRouter serverRouter = new(_ => { });
        serverRouter.Subscribe<TextMessagePacket>(
            (packet, sender, token) => sender.SendAsync(new TextMessagePacket($"re: {packet.Message}"), token));
        _ = pair.Client.RunAsync(Router);
        _ = pair.Server.RunAsync(serverRouter);

        await pair.Client.SendAsync(new TextMessagePacket("hi"));

        Assert.Equal("re: hi", await ReadAsync(Messages));
    }

    [Fact]
    public async Task DisposeAsync_EndsBothReceiveLoopsNormally()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        (PacketRouter? Router, ChannelReader<string>? Messages) = CreateCollector();
        Task client = pair.Client.RunAsync(Router);
        Task server = pair.Server.RunAsync(new PacketRouter(_ => { }));

        await pair.Server.SendAsync(new TextMessagePacket("ready"));
        await ReadAsync(Messages);

        await pair.Client.DisposeAsync().AsTask().WaitAsync(timeout);
        await Task.WhenAll(client, server).WaitAsync(timeout);

        Assert.False(pair.Client.IsConnected);
        Assert.False(pair.Server.IsConnected);
    }

    [Fact]
    public async Task RunAsync_Cancellation_ThrowsAndClosesConnection()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        using CancellationTokenSource source = new();
        Task loop = pair.Server.RunAsync(new PacketRouter(_ => { }), source.Token);

        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => loop.WaitAsync(timeout));
        Assert.False(pair.Server.IsConnected);
    }

    [Fact]
    public async Task RunAsync_SecondCall_Throws()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();
        _ = pair.Server.RunAsync(new PacketRouter(_ => { }));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => pair.Server.RunAsync(new PacketRouter(_ => { })));
    }

    [Fact]
    public async Task DisposedConnection_RejectsSendAndRun()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();

        await Task.WhenAll(pair.Client.DisposeAsync().AsTask(), pair.Client.DisposeAsync().AsTask())
            .WaitAsync(timeout);

        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => pair.Client.SendAsync(new TextMessagePacket("late")));
        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => pair.Client.RunAsync(new PacketRouter(_ => { })));
    }

    [Fact]
    public async Task SendAsync_CancelledBeforeSending_KeepsConnection()
    {
        await using ConnectionPair pair = await ConnectionPair.CreateAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => pair.Client.SendAsync(new TextMessagePacket("x"), new CancellationToken(canceled: true)));

        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task ConnectAsync_UnknownServer_ReportsFingerprint()
    {
        await using TestServer server = new();

        var exception = await Assert.ThrowsAsync<UntrustedCertificateException>(
            () => Connection.ConnectAsync(server.EndPoint, null).WaitAsync(timeout));

        Assert.Equal(TestEnvironment.Fingerprint, exception.Fingerprint);
    }

    [Fact]
    public async Task ConnectAsync_ChangedFingerprint_ReportsNewFingerprint()
    {
        await using TestServer server = new();

        var exception = await Assert.ThrowsAsync<UntrustedCertificateException>(
            () => Connection.ConnectAsync(server.EndPoint, new string('0', 64)).WaitAsync(timeout));

        Assert.Equal(TestEnvironment.Fingerprint, exception.Fingerprint);
    }

    [Fact]
    public async Task ConnectAsync_AcceptsFormattedFingerprint()
    {
        await using TestServer server = new();
        string formatted = string.Join(
            ':', TestEnvironment.Fingerprint.ToLowerInvariant().Chunk(2).Select(pair => new string(pair)));

        await using Connection connection =
            await Connection.ConnectAsync(server.EndPoint, formatted).WaitAsync(timeout);

        Assert.True(connection.IsConnected);
        Assert.Equal(server.EndPoint, connection.RemoteEndPoint);
    }

    [Fact]
    public async Task ConnectAsync_InvalidFingerprint_Throws()
        => await Assert.ThrowsAsync<ArgumentException>(
            () => Connection.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 1), "invalid"));

    [Fact]
    public async Task ConnectAsync_WithoutServer_Throws()
    {
        IPEndPoint endPoint;
        using (TcpListener listener = new(IPAddress.Loopback, 0))
        {
            listener.Start();
            endPoint = (IPEndPoint)listener.LocalEndpoint;
        }

        await Assert.ThrowsAnyAsync<SocketException>(
            () => Connection.ConnectAsync(endPoint, null).WaitAsync(timeout));
    }
}
