using Spotlight.Networking.Connections;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace Spotlight.Networking.Tests.Helpers;

internal sealed class RawPeer(TcpClient client, SslStream stream, Connection connection) : IAsyncDisposable
{
    public SslStream Stream { get; } = stream;
    public Connection Connection { get; } = connection;

    public static async Task<RawPeer> CreateAsync()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        using CancellationTokenSource timeout = new(TestEnvironment.Timeout);

        TcpClient client = new() { NoDelay = true };
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        TcpClient accepted = await listener.AcceptTcpClientAsync(timeout.Token);

        Task<Connection> accept = Connection.AcceptAsync(accepted, TestEnvironment.Certificate, timeout.Token);
        SslStream stream = new(client.GetStream(), false, (_, _, _, _) => true);
        await stream.AuthenticateAsClientAsync("localhost").WaitAsync(TestEnvironment.Timeout);

        return new RawPeer(client, stream, await accept);
    }

    public void Abort() => client.Dispose();
    public async ValueTask DisposeAsync()
    {
        client.Dispose();
        await Stream.DisposeAsync();
        await Connection.DisposeAsync();
    }
}
