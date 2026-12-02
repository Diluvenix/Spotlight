using Spotlight.Networking.Transport;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpServerTransportLifecycleTests
    {
        [Fact]
        public void Start_ShouldAssignAvailablePort()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            Assert.Equal(TransportState.Running, server.State);
            Assert.True(server.LocalEndpoint.Port > 0);
        }

        [Fact]
        public void Start_WhenAlreadyRunning_ShouldThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();

            Assert.Throws<InvalidOperationException>(server.Start);
        }
        [Fact]
        public void Start_WhenAlreadyStopped_ShouldThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            server.Stop();

            Assert.Throws<InvalidOperationException>(server.Start);
        }


        [Fact]
        public void Stop_ShouldStopListener()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            server.Stop();

            Assert.Equal(TransportState.Stopped, server.State);
        }
        [Fact]
        public void Stop_WhenAlreadyStopped_ShouldNotThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            server.Stop();
            server.Stop();
            server.Stop();

            Assert.Equal(TransportState.Stopped, server.State);
        }
        [Fact]
        public void Stop_BeforeStart_ShouldNotThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Stop();

            Assert.Equal(TransportState.Created, server.State);
        }


        [Fact]
        public void Dispose_ShouldSetDisposedState()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Dispose();

            Assert.Equal(TransportState.Disposed, server.State);
        }
        [Fact]
        public void Dispose_WhenAlreadyDisposed_ShouldNotThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Dispose();
            server.Dispose();
            server.Dispose();

            Assert.Equal(TransportState.Disposed, server.State);
        }


        [Fact]
        public async Task Accept_BeforeStart_ShouldThrowAsync()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();

            await Assert.ThrowsAsync<InvalidOperationException>(
                async () => await server.AcceptClientAsync()
            );
        }
        [Fact]
        public async Task Accept_AfterStop_ShouldThrow()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            server.Stop();

            await Assert.ThrowsAsync<InvalidOperationException>(
                async () => await server.AcceptClientAsync()
            );
        }
    }
}
