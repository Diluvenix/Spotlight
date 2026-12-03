using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpClientServerTransport
    {
        [Fact]
        public async Task ClientAndServer_ShouldExchangeData()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            using TcpClient client = await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token);
            using TcpClient acceptedClient = await acceptTask;

            byte[] expected = [1, 2, 3, 4];
            byte[] received = new byte[expected.Length];

            await client.GetStream().WriteAsync(expected, timeout.Token);
            await acceptedClient.GetStream().ReadExactlyAsync(received, timeout.Token);
            Assert.Equal(expected, received);

            await acceptedClient.GetStream().WriteAsync(expected, timeout.Token);
            await client.GetStream().ReadExactlyAsync(received, timeout.Token);
            Assert.Equal(expected, received);
        }

        [Fact]
        public async Task ClientDisconnect_ShouldBeObservedByServer()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            using TcpClient client = await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token);
            using TcpClient acceptedClient = await acceptTask;

            client.Dispose();
            byte[] buffer = new byte[1];
            int bytesRead = await acceptedClient.GetStream().ReadAsync(buffer, timeout.Token);

            Assert.Equal(0, bytesRead);
        }

        [Fact]
        public async Task MultipleClients_ShouldExchangeDataIndependently()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
            const int clientCount = 5;

            Task<TcpClient>[] acceptTasks = [.. 
                Enumerable.Range(0, clientCount)
                .Select(_ => server.AcceptClientAsync(timeout.Token).AsTask())
            ];

            TcpClient[] clients = new TcpClient[clientCount];
            TcpClient[] acceptedClients = [];

            try
            {
                for (int i = 0; i < clientCount; i++)
                {
                    clients[i] = await TcpClientTransport.ConnectAsync(
                        server.LocalEndpoint,
                        cancellationToken: timeout.Token);
                }

                acceptedClients = await Task.WhenAll(acceptTasks);

                Task[] serverTasks = [.. acceptedClients.Select(async accepted =>
                {
                    byte[] request = new byte[1];
                    await accepted.GetStream().ReadExactlyAsync(request, timeout.Token);

                    byte[] response = [(byte)(request[0] + 1)];
                    await accepted.GetStream().WriteAsync(response, timeout.Token);
                })];

                Task[] clientTasks = [.. clients.Select(async (client, index) =>
                {
                    byte[] request = [(byte)index];
                    await client.GetStream().WriteAsync(request, timeout.Token);

                    byte[] response = new byte[1];
                    await client.GetStream().ReadExactlyAsync(response, timeout.Token);

                    Assert.Equal((byte)(index + 1), response[0]);
                })];

                await Task.WhenAll(serverTasks.Concat(clientTasks));
            }
            finally
            {
                foreach (TcpClient accepted in acceptedClients)
                    accepted.Dispose();

                foreach (TcpClient client in clients)
                    client?.Dispose();
            }
        }

        [Fact]
        public async Task ServerTransport_ShouldApplyConfiguredNoDelayToAcceptedClient()
        {
            TcpListenerOptions options = new(
                new IPEndPoint(IPAddress.Loopback, 0),
                backlog: 10,
                noDelay: false);

            using TcpServerTransport server = new(options);
            server.Start();

            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();

            using TcpClient client = await TcpClientTransport.ConnectAsync(
                server.LocalEndpoint,
                noDelay: true,
                cancellationToken: timeout.Token);
            using TcpClient accepted = await acceptTask;

            Assert.False(accepted.NoDelay);
            Assert.True(client.NoDelay);
        }
    }
}
