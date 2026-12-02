using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpServerTransportOwnershipTests
    {
        [Fact]
        public async Task Stop_ShouldNotCloseAlreadyAcceptedClients()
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

            server.Stop();
            byte[] expected = [1, 2, 3, 4];
            byte[] received = new byte[expected.Length];

            await client.GetStream().WriteAsync(expected, timeout.Token);
            await acceptedClient.GetStream().ReadExactlyAsync(received, timeout.Token);

            Assert.Equal(expected, received);
        }
    }
}
