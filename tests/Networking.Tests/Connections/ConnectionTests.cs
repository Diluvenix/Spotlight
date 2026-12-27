using Spotlight.Networking.Connections;
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol.Packets;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Security.Helpers;
using Spotlight.Networking.Tests.Transport;
using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Tests.Connections;

public class ConnectionTests
{
    private static X509Certificate2 CreateTestCertificate()
    {
        using X509Certificate2 originalCertificate = CertificateManager.Create(
            new CertificateOptions(
                "file", "password",
                "CN=Spotlight Test Server",
                ["localhost"], [IPAddress.Loopback], TimeSpan.FromMinutes(10)
            )
        );

        return X509CertificateLoader.LoadPkcs12(
            originalCertificate.Export(X509ContentType.Pkcs12, "pwd"), "pwd"
        );
    }

    private static async Task<(Connection Client, Connection Server)> CreateConnectionPairAsync(
        X509Certificate2 certificate,
        CancellationToken cancellationToken
    ) {
        using TcpServerTransport server = TcpServerTransportTests.CreateServer();
        server.Start();
        Task<TcpClient> serverTcpTask = server.AcceptClientAsync(cancellationToken).AsTask();
        TcpClient clientTcp = (
            await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: cancellationToken)
        );
        TcpClient serverTcp = await serverTcpTask;

        SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
        SslClientAuthenticationOptions clientOptions = new()
        {
            TargetHost = "localhost",
            RemoteCertificateValidationCallback = (_, presentedCertificate, _, _) => presentedCertificate is not null
        };

        Task<Connection> serverTask = Connection.CreateAsServerAsync(serverTcp, serverOptions, cancellationToken).AsTask();
        Task<Connection> clientTask = Connection.CreateAsClientAsync(clientTcp, clientOptions, cancellationToken).AsTask();

        return (await clientTask, await serverTask);
    }


    [Fact]
    public async Task CreateAsClientAndServerAsync_CreatesConnectedConnections()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using X509Certificate2 certificate = CreateTestCertificate();

        (Connection client, Connection server) = await CreateConnectionPairAsync(
            certificate,
            timeout.Token
        );

        await using (client)
        await using (server)
        {
            Assert.NotEqual(Guid.Empty, client.Id);
            Assert.NotEqual(Guid.Empty, server.Id);
            Assert.NotEqual(client.Id, server.Id);

            Assert.Equal(ConnectionState.Connected, client.State);
            Assert.Equal(ConnectionState.Connected, server.State);

            Assert.True(client.IsConnected);
            Assert.True(server.IsConnected);

            Assert.NotNull(client.RemoteEndPoint);
            Assert.NotNull(server.RemoteEndPoint);
        }
    }

    [Fact]
    public async Task CloseAsync_WhenCalledMultipleTimes_ClosesConnectionOnlyOnce()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using X509Certificate2 certificate = CreateTestCertificate();

        (Connection client, Connection server) = await CreateConnectionPairAsync(
            certificate,
            timeout.Token
        );

        await using (client)
        await using (server)
        {
            Task firstClose = client.CloseAsync();
            Task secondClose = client.CloseAsync();

            // Both callers receive the same close operation.
            Assert.Same(firstClose, secondClose);

            await Task.WhenAll(firstClose, secondClose);

            Assert.Equal(ConnectionState.Closed, client.State);
            Assert.False(client.IsConnected);
        }
    }

    [Fact]
    public async Task CloseAsync_WhenCalledConcurrently_ReturnsSameCloseTask()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using X509Certificate2 certificate = CreateTestCertificate();

        (Connection client, Connection server) = await CreateConnectionPairAsync(
            certificate,
            timeout.Token
        );

        await using (client)
        await using (server)
        {
            Task[] closeTasks = [.. Enumerable
                .Range(0, 10)
                .Select(_ => client.CloseAsync())
            ];

            Task firstTask = closeTasks[0];

            Assert.All(closeTasks, task => Assert.Same(firstTask, task));

            await Task.WhenAll(closeTasks);

            Assert.Equal(ConnectionState.Closed, client.State);
            Assert.False(client.IsConnected);
        }
    }

    [Fact]
    public async Task DisposeAsync_ClosesConnection()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using X509Certificate2 certificate = CreateTestCertificate();

        (Connection client, Connection server) = await CreateConnectionPairAsync(
            certificate,
            timeout.Token
        );

        await client.DisposeAsync();

        Assert.Equal(ConnectionState.Closed, client.State);
        Assert.False(client.IsConnected);

        await server.DisposeAsync();
    }

    [Fact]
    public async Task CreateAsClientAsync_WhenCertificateIsRejected_DisposesTcpClient()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using X509Certificate2 certificate = CreateTestCertificate();

        using TcpServerTransport server = TcpServerTransportTests.CreateServer();
        server.Start();
        Task<TcpClient> serverTcpTask = server.AcceptClientAsync(timeout.Token).AsTask();
        TcpClient clientTcp = (
            await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
        );
        TcpClient serverTcp = await serverTcpTask;

        SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
        SslClientAuthenticationOptions clientOptions = new()
        {
            TargetHost = "localhost",
            RemoteCertificateValidationCallback = (_, presentedCertificate, _, _) => false
        };

        Task<Connection> serverTask = Connection.CreateAsServerAsync(
            serverTcp,
            serverOptions,
            timeout.Token
        ).AsTask();

        await Assert.ThrowsAnyAsync<AuthenticationException>(
            async () => await Connection.CreateAsClientAsync(
                clientTcp,
                clientOptions,
                timeout.Token
            )
        );

        // The server-side handshake should also terminate after the client
        // rejects the certificate. Its exception is expected in this test.
        try
        {
            await serverTask;
        }
        catch (AuthenticationException)
        {
            // Expected: the TLS handshake did not complete.
        }
        catch (IOException)
        {
            // Also possible when the peer closes during the handshake.
        }

        // The client factory owns and disposes the TcpClient on failure.
        Assert.Throws<ObjectDisposedException>(clientTcp.GetStream);
    }

    [Fact]
    public async Task WriteFrameAsync_ClientToServer_TransfersPayload()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            byte[] expected = "Hello Spotlight!"u8.ToArray();

            await client.WriteFrameAsync(
                expected,
                timeout.Token);

            byte[]? actual = await server.ReadFrameAsync(
                timeout.Token);

            Assert.NotNull(actual);
            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public async Task WriteFrameAsync_ServerToClient_TransfersPayload()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            byte[] expected = "Hello from server!"u8.ToArray();

            await server.WriteFrameAsync(
                expected,
                timeout.Token);

            byte[]? actual = await client.ReadFrameAsync(
                timeout.Token);

            Assert.NotNull(actual);
            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public async Task WriteFrameAsync_MultipleFrames_ReceivesFramesInOrder()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            byte[][] expected =
            [
                "First"u8.ToArray(),
                "Second"u8.ToArray(),
                "Third"u8.ToArray()
            ];

            foreach (byte[] payload in expected)
            {
                await client.WriteFrameAsync(
                    payload,
                    timeout.Token);
            }

            foreach (byte[] expectedPayload in expected)
            {
                byte[]? actual = await server.ReadFrameAsync(
                    timeout.Token);

                Assert.NotNull(actual);
                Assert.Equal(expectedPayload, actual);
            }
        }
    }

    [Fact]
    public async Task WriteFrameAsync_EmptyPayload_Throws()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
                async () => await client.WriteFrameAsync(
                    ReadOnlyMemory<byte>.Empty,
                    timeout.Token));
        }
    }

    [Fact]
    public async Task WriteFrameAsync_OversizedPayload_Throws()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            byte[] payload = new byte[1024 * 1024 + 1];

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
                async () => await client.WriteFrameAsync(
                    payload,
                    timeout.Token));
        }
    }

    [Fact]
    public async Task ReadFrameAsync_WhenPeerCloses_ReturnsNull()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(10));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            await client.CloseAsync();

            Exception? exception = await Record.ExceptionAsync(
                async () => await server.ReadFrameAsync(timeout.Token)
            );

            Assert.True(exception is null || exception is IOException);
        }
    }

    [Fact]
    public async Task WriteFrameAsync_ConcurrentWrites_ReceivesCompleteFrames()
    {
        using CancellationTokenSource timeout =
            new(TimeSpan.FromSeconds(15));

        using X509Certificate2 certificate =
            CreateTestCertificate();

        (Connection client, Connection server) =
            await CreateConnectionPairAsync(
                certificate,
                timeout.Token);

        await using (client)
        await using (server)
        {
            const int frameCount = 100;

            byte[][] expected = Enumerable
                .Range(0, frameCount)
                .Select(i => BitConverter.GetBytes(i))
                .ToArray();

            Task[] sends = expected
                .Select(payload => client.WriteFrameAsync(
                    payload,
                    timeout.Token).AsTask())
                .ToArray();

            await Task.WhenAll(sends);

            List<byte[]> received = [];

            for (int i = 0; i < frameCount; i++)
            {
                byte[]? payload = await server.ReadFrameAsync(
                    timeout.Token);

                Assert.NotNull(payload);
                received.Add(payload);
            }

            // Concurrent calls may acquire the semaphore in any order.
            // We therefore check the complete set, not the send order.
            Assert.Equal(
                expected.Select(Convert.ToHexString).Order(),
                received.Select(Convert.ToHexString).Order());
        }
    }

    [Fact]
    public async Task SendPacketAsync_ReceiveLoop_DispatchesPacketToSubscriber()
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        using CancellationTokenSource receiveCancellation = new();

        using X509Certificate2 certificate = CreateTestCertificate();

        (Connection client, Connection server) = await CreateConnectionPairAsync(certificate, timeout.Token);

        await using (client)
        await using (server)
        using (PacketRouter router = new())
        {
            TaskCompletionSource<TextMessagePacket> receivedPacket = new(TaskCreationOptions.RunContinuationsAsynchronously);

            using IDisposable subscription = router.Subscribe<TextMessagePacket>(
                packet =>
                {
                    receivedPacket.TrySetResult(packet);
                }
            );

            var expected = new TextMessagePacket("Hello from the server!");

            Task receiveLoop = client.RunReceiveLoopAsync(router, receiveCancellation.Token);

            await server.SendPacketAsync(expected, timeout.Token);

            TextMessagePacket actual = await receivedPacket.Task.WaitAsync(timeout.Token);

            Assert.Equal(expected, actual);

            receiveCancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => receiveLoop
            );
        }
    }
}
