using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpClientTransportTests
    {
        [Fact]
        public async Task ConnectAsync_ShouldConnectToRunningServer()
        {
            using TcpListener server = new(IPAddress.Loopback, 0);
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptTcpClientAsync(timeout.Token).AsTask();

            using TcpClient client = await TcpClientTransport.ConnectAsync(
                (IPEndPoint)server.LocalEndpoint, 
                cancellationToken: timeout.Token
            );
            using TcpClient acceptedClient = await acceptTask;

            Assert.True(client.Connected);
            Assert.True(acceptedClient.Connected);
        }

        [Fact]
        public async Task ConnectAsync_ShouldThrowWhenNoServerIsListening()
        {
            await Assert.ThrowsAsync<SocketException>(
                () => TcpClientTransport.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 1)).AsTask()
            );
        }

        [Fact]
        public async Task ConnectAsync_WithCancelledToken_ShouldThrowOperationCanceledException()
        {
            using CancellationTokenSource cancellationTokenSource = new();
            cancellationTokenSource.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => TcpClientTransport.ConnectAsync(
                    new IPEndPoint(IPAddress.Loopback, 1),
                    cancellationToken: cancellationTokenSource.Token
                ).AsTask()
            );
        }

        [Fact]
        public async Task ConnectAsync_ShouldConnectToServerTransport()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            using TcpClient client = await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token);
            using TcpClient acceptedClient = await acceptTask;

            Assert.True(client.Connected);
            Assert.True(acceptedClient.Connected);
        }
    }
}
