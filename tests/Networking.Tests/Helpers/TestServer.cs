using Spotlight.Networking.Connections;
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol.Packets;
using System.Collections.Concurrent;
using System.Net;

namespace Spotlight.Networking.Tests.Helpers;

internal sealed class TestServer : IAsyncDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly ConnectionListener listener = new(
        new IPEndPoint(IPAddress.Loopback, 0), TestEnvironment.Certificate);
    private readonly Task run;

    public IPEndPoint EndPoint => listener.LocalEndPoint;
    public ConcurrentQueue<Exception> Errors { get; } = new();
    public TaskCompletionSource<Exception> FirstError { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TestServer(Func<Connection, CancellationToken, Task>? handler = null)
    {
        run = listener.RunAsync(handler ?? EchoAsync, Report, stop.Token);
    }

    public Task<Connection> ConnectAsync()
        => Connection.ConnectAsync(EndPoint, TestEnvironment.Fingerprint)
            .WaitAsync(TestEnvironment.Timeout);

    private void Report(Exception exception)
    {
        Errors.Enqueue(exception);
        FirstError.TrySetResult(exception);
    }

    private Task EchoAsync(Connection connection, CancellationToken cancellationToken)
    {
        PacketRouter router = new(Report);
        router.Subscribe<TextMessagePacket>((packet, sender, token) => sender.SendAsync(packet, token));

        return connection.RunAsync(router, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync();

        try
        {
            await run.WaitAsync(TestEnvironment.Timeout);
        }
        catch (OperationCanceledException) { }

        listener.Dispose();
    }
}
