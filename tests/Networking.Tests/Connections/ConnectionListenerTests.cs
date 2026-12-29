using System.Net;
using System.Net.Sockets;
using Spotlight.Networking.Connections;
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol.Packets;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Connections;

public class ConnectionListenerTests
{
    private static readonly TimeSpan timeout = TestEnvironment.Timeout;

    private static async Task AssertEchoAsync(Connection connection)
    {
        TaskCompletionSource<string> reply = new(TaskCreationOptions.RunContinuationsAsynchronously);
        PacketRouter router = new(exception => reply.TrySetException(exception));
        router.Subscribe<TextMessagePacket>(packet => { reply.TrySetResult(packet.Message); });
        _ = connection.RunAsync(router);

        await connection.SendAsync(new TextMessagePacket("echo"));

        Assert.Equal("echo", await reply.Task.WaitAsync(timeout));
    }

    [Fact]
    public async Task RunAsync_ServesSeveralClients()
    {
        await using TestServer server = new();
        await using Connection first = await server.ConnectAsync();
        await using Connection second = await server.ConnectAsync();

        await AssertEchoAsync(first);
        await AssertEchoAsync(second);
        Assert.Empty(server.Errors);
    }

    [Fact]
    public async Task RunAsync_StalledHandshake_DoesNotBlockOtherClients()
    {
        await using TestServer server = new();
        using TcpClient stalled = new();
        await stalled.ConnectAsync(server.EndPoint);

        await using Connection client = await server.ConnectAsync();

        await AssertEchoAsync(client);
    }

    [Fact]
    public async Task RunAsync_FailedHandshake_IsReportedAndServerContinues()
    {
        await using TestServer server = new();
        using (TcpClient invalid = new())
        {
            await invalid.ConnectAsync(server.EndPoint);
            await invalid.GetStream().WriteAsync("this is not TLS\r\n\r\n"u8.ToArray());
            await server.FirstError.Task.WaitAsync(timeout);
        }

        await using Connection client = await server.ConnectAsync();

        await AssertEchoAsync(client);
    }

    [Fact]
    public async Task RunAsync_HandlerFailure_IsReported()
    {
        InvalidOperationException expected = new("handler failed");
        await using TestServer server = new((_, _) => Task.FromException(expected));

        await using Connection client = await server.ConnectAsync();

        Assert.Same(expected, await server.FirstError.Task.WaitAsync(timeout));
    }

    [Fact]
    public async Task RunAsync_ClosesConnectionAfterHandlerReturns()
    {
        await using TestServer server = new((_, _) => Task.CompletedTask);
        await using Connection client = await server.ConnectAsync();

        await client.RunAsync(new PacketRouter(_ => { })).WaitAsync(timeout);

        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task RunAsync_Cancellation_EndsWithoutReportingErrors()
    {
        using ConnectionListener listener = CreateListener();
        using CancellationTokenSource source = new();
        List<Exception> errors = [];
        Task run = listener.RunAsync((_, _) => Task.CompletedTask, errors.Add, source.Token);

        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(timeout));
        Assert.Empty(errors);
    }

    [Fact]
    public async Task Dispose_EndsRunAsync()
    {
        ConnectionListener listener = CreateListener();
        using CancellationTokenSource source = new();
        Task run = Task.Run(
            () => listener.RunAsync((_, _) => Task.CompletedTask, _ => { }, source.Token));
        await Task.Delay(100);

        listener.Dispose();

        try
        {
            Exception? exception = await Record.ExceptionAsync(() => run.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.NotNull(exception);
            Assert.IsNotType<TimeoutException>(exception);
        }
        finally
        {
            await source.CancelAsync();
        }
    }

    private static ConnectionListener CreateListener()
        => new(new IPEndPoint(IPAddress.Loopback, 0), TestEnvironment.Certificate);
}
