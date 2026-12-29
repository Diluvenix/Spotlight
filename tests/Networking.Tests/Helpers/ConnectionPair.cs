using Spotlight.Networking.Connections;
using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Tests.Helpers;

internal sealed class ConnectionPair(Connection client, Connection server) : IAsyncDisposable
{
    public Connection Client { get; } = client;
    public Connection Server { get; } = server;

    public static async Task<ConnectionPair> CreateAsync()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();

        using CancellationTokenSource timeout = new(TestEnvironment.Timeout);

        Task<Connection> connect = Connection.ConnectAsync(
            (IPEndPoint)listener.LocalEndpoint, TestEnvironment.Fingerprint, timeout.Token);
        TcpClient accepted = await listener.AcceptTcpClientAsync(timeout.Token);
        Connection server = await Connection.AcceptAsync(accepted, TestEnvironment.Certificate, timeout.Token);

        return new ConnectionPair(await connect, server);
    }

    public async ValueTask DisposeAsync()
    {
        await Client.DisposeAsync();
        await Server.DisposeAsync();
    }
}
