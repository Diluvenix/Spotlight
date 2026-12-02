using Spotlight.Networking.Transport;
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
    }
}
