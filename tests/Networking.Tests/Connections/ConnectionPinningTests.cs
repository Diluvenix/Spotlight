using Spotlight.Networking.Connections;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Security.Helpers;
using Spotlight.Networking.Tests.Transport;
using Spotlight.Networking.Transport;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Tests.Connections
{
    public class ConnectionPinningTests
    {
        private static X509Certificate2 CreateServerCertificate()
        {
            using X509Certificate2 original = TestCertificateFactory.CreateValid();

            return X509CertificateLoader.LoadPkcs12(
                original.Export(X509ContentType.Pkcs12, "pwd"), "pwd");
        }

        private static async Task<Connection?> AcceptOnceAsync(
            TcpServerTransport server,
            X509Certificate2 certificate,
            CancellationToken cancellationToken)
        {
            TcpClient tcpClient = await server.AcceptClientAsync(cancellationToken);
            SslServerAuthenticationOptions options = new() { ServerCertificate = certificate };

            try
            {
                return await Connection.CreateAsServerAsync(tcpClient, options, cancellationToken);
            }
            catch (Exception exception) when (exception is AuthenticationException or IOException)
            {
                return null;
            }
        }

        [Fact]
        public async Task ConnectAsync_WithUnknownFingerprint_ThrowsWithPresentedFingerprint()
        {
            using X509Certificate2 certificate = CreateServerCertificate();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            Task<Connection?> serverTask = AcceptOnceAsync(server, certificate, timeout.Token);

            UntrustedCertificateException exception =
                await Assert.ThrowsAsync<UntrustedCertificateException>(
                    () => Connection.ConnectAsClientAsync(server.LocalEndpoint, null, timeout.Token).AsTask()
                );

            await using Connection? serverConnection = await serverTask;

            Assert.Equal(CertificateFingerprint.Calculate(certificate), exception.Fingerprint);
        }

        [Fact]
        public async Task ConnectAsync_WithMatchingFingerprint_Connects()
        {
            using X509Certificate2 certificate = CreateServerCertificate();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            Task<Connection?> serverTask = AcceptOnceAsync(server, certificate, timeout.Token);

            await using Connection client = await Connection.ConnectAsClientAsync(
                server.LocalEndpoint,
                CertificateFingerprint.Calculate(certificate),
                timeout.Token
            );

            await using Connection? serverConnection = await serverTask;

            Assert.NotNull(serverConnection);
            Assert.True(client.IsConnected);
        }

        [Fact]
        public async Task ConnectAsync_WithChangedFingerprint_ThrowsWithNewFingerprint()
        {
            using X509Certificate2 pinnedCertificate = CreateServerCertificate();
            using X509Certificate2 newCertificate = CreateServerCertificate();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            Task<Connection?> serverTask = AcceptOnceAsync(server, newCertificate, timeout.Token);

            UntrustedCertificateException exception =
                await Assert.ThrowsAsync<UntrustedCertificateException>(
                    () => Connection.ConnectAsClientAsync(
                        server.LocalEndpoint,
                        CertificateFingerprint.Calculate(pinnedCertificate),
                        timeout.Token).AsTask()
                    );

            await using Connection? serverConnection = await serverTask;

            Assert.Equal(CertificateFingerprint.Calculate(newCertificate), exception.Fingerprint);
        }
    }
}