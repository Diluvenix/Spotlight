using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpServerTransportAcceptTests
    {
        [Fact]
        public async Task AcceptClientAsync_ShouldAcceptIncomingClient()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            using TcpClient client = new();
            await client.ConnectAsync(
                IPAddress.Loopback,
                server.LocalEndpoint.Port,
                timeout.Token
            );
            using TcpClient acceptedClient = await acceptTask;

            Assert.True(acceptedClient.Connected);
            Assert.True(client.Connected);
        }

        [Fact]
        public async Task AcceptClientAsync_ShouldAcceptMultipleClients()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            const int clientCount = 5;

            Task<TcpClient>[] acceptTasks = [.. Enumerable
                .Range(0, clientCount)
                .Select(_ => server.AcceptClientAsync(timeout.Token).AsTask())];

            TcpClient[] clients = new TcpClient[clientCount];

            try
            {
                for (int i = 0; i < clientCount; i++)
                {
                    clients[i] = new();
                    await clients[i].ConnectAsync(
                        IPAddress.Loopback,
                        server.LocalEndpoint.Port,
                        timeout.Token
                    );
                }

                TcpClient[] acceptedClients = await Task.WhenAll(acceptTasks);

                Assert.Equal(clientCount, acceptedClients.Length);
                Assert.All(acceptedClients, c => Assert.True(c.Connected));

                Assert.Equal(clientCount, clients.Length);
                Assert.All(clients, c => Assert.True(c.Connected));

                foreach (TcpClient acceptedClient in acceptedClients)
                    acceptedClient.Dispose();
            }
            finally
            {
                foreach (TcpClient client in clients)
                    client.Dispose();
            }
        }

        [Fact]
        public async Task AcceptClientAsync_WhenCancelled_ShouldThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            using CancellationTokenSource cancellation = new();

            Task<TcpClient> acceptTask = server.AcceptClientAsync(cancellation.Token).AsTask();

            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => acceptTask
            );

            Assert.Equal(TransportState.Running, server.State);
        }

        [Fact]
        public async Task Stop_WhenAcceptIsPending_ShouldCancelAccept()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            Task<TcpClient> acceptTastk = server.AcceptClientAsync().AsTask();

            server.Stop();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => acceptTastk
            );

            Assert.Equal(TransportState.Stopped, server.State);
        }

        [Fact]
        public async Task Dispose_WhenAcceptIsPending_ShouldCancelAccept()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            Task<TcpClient> acceptTastk = server.AcceptClientAsync().AsTask();

            server.Dispose();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => acceptTastk
            );

            Assert.Equal(TransportState.Disposed, server.State);
        }
    }
}
