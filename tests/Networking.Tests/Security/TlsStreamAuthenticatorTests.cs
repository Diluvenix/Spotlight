using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Transport;
using Spotlight.Networking.Transport;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Tests.Security
{
    public class TlsStreamAuthenticatorTests
    {
        [Fact]
        public async Task AuthenticateAsync_WithValidCertificate_AuthenticatesBothEndpoints()
        {
            using X509Certificate2 originalCertificate = CertificateManager.Create(new CertificateOptions(
                    "file", "password",
                    "CN=Spotlight Test Server",
                    ["localhost"], [IPAddress.Loopback], TimeSpan.FromMinutes(10)
                )
            );
            using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
                originalCertificate.Export(X509ContentType.Pkcs12, "pwd"), "pwd"
            );

            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();
            Stream clientTransport = (
                await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
            ).GetStream();
            Stream serverTransport = (await acceptTask).GetStream();

            SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
            SslClientAuthenticationOptions clientOptions = new()
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, presentedCertificate, _, _) => presentedCertificate is not null
            };

            Task<SslStream> serverTask = TlsStreamAuthenticator.AuthenticateAsServerAsync(
                serverTransport, serverOptions, timeout.Token
            );
            Task<SslStream> clientTask = TlsStreamAuthenticator.AuthenticateAsClientAsync(
                clientTransport, clientOptions, timeout.Token
            );

            using SslStream serverSsl = await serverTask;
            using SslStream clientSsl = await clientTask;

            Assert.True(serverSsl.IsAuthenticated);
            Assert.True(clientSsl.IsAuthenticated);

            Assert.True(serverSsl.IsEncrypted);
            Assert.True(clientSsl.IsEncrypted);

            Assert.False(serverSsl.IsMutuallyAuthenticated);
            Assert.False(clientSsl.IsMutuallyAuthenticated);
        }

        [Fact]
        public async Task AuthenticateAsync_WithTrustedCertificate_AuthenticatesBothEndpoints()
        {
            using X509Certificate2 originalCertificate = CertificateManager.Create(new CertificateOptions(
                    "file", "password",
                    "CN=Spotlight Test Server",
                    ["localhost"], [IPAddress.Loopback], TimeSpan.FromMinutes(10)
                )
            );
            using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
                originalCertificate.Export(X509ContentType.Pkcs12, "pwd"), "pwd"
            );
            string fingerprint = CertificateFingerprint.Calculate(certificate);

            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();
            Stream clientTransport = (
                await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
            ).GetStream();
            Stream serverTransport = (await acceptTask).GetStream();

            SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
            SslClientAuthenticationOptions clientOptions = new()
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback =
                    (_, presentedCertificate, _, _) =>
                    {
                        if (presentedCertificate is not X509Certificate2 x509Certificate)
                            return false;

                        return CertificateFingerprint.Matches(x509Certificate, fingerprint);
                    }
            };

            Task<SslStream> serverTask = TlsStreamAuthenticator.AuthenticateAsServerAsync(
                serverTransport, serverOptions, timeout.Token
            );
            Task<SslStream> clientTask = TlsStreamAuthenticator.AuthenticateAsClientAsync(
                clientTransport, clientOptions, timeout.Token
            );
            
            using SslStream serverSsl = await serverTask;
            using SslStream clientSsl = await clientTask;

            Assert.True(serverSsl.IsAuthenticated);
            Assert.True(clientSsl.IsAuthenticated);
            Assert.True(serverSsl.IsEncrypted);
            Assert.True(clientSsl.IsEncrypted);
            Assert.False(serverSsl.IsMutuallyAuthenticated);
            Assert.False(clientSsl.IsMutuallyAuthenticated);
        }

        [Fact]
        public async Task AuthenticateAsClientAsync_WhenCertificateIsRejected_ThrowsAuthenticationException()
        {
            using X509Certificate2 originalCertificate = CertificateManager.Create(new CertificateOptions(
                    "file", "password",
                    "CN=Spotlight Test Server",
                    ["localhost"], [IPAddress.Loopback], TimeSpan.FromMinutes(10)
                )
            );
            using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
                originalCertificate.Export(X509ContentType.Pkcs12, "pwd"), "pwd"
            );

            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();
            Stream clientTransport = (
                await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
            ).GetStream();
            Stream serverTransport = (await acceptTask).GetStream();

            SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
            SslClientAuthenticationOptions clientOptions = new()
            {
                TargetHost = "localhost",

                RemoteCertificateValidationCallback =
                    (_, _, _, _) => false
            };

            Task<SslStream> serverTask = TlsStreamAuthenticator.AuthenticateAsServerAsync(
                serverTransport, serverOptions, timeout.Token
            );

            Task<SslStream> clientTask = TlsStreamAuthenticator.AuthenticateAsClientAsync(
                    clientTransport, clientOptions, timeout.Token
            );

            await Assert.ThrowsAnyAsync<AuthenticationException>(
                async () => await clientTask
            );

            timeout.Cancel();

            try
            {
                using SslStream serverSsl = await serverTask;
            }
            catch (Exception)
            {
                // Expected: the client rejected the TLS handshake.
            }
        }

        [Fact]
        public async Task AuthenticateAsClientAsync_WhenCancelled_DisposesTransport()
        {
            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();
            Stream clientTransport = (
                await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
            ).GetStream();
            Stream serverTransport = (await acceptTask).GetStream();

            SslClientAuthenticationOptions clientOptions = new()
            {
                TargetHost = "localhost"
            };

            using CancellationTokenSource cancellation = new();

            Task<SslStream> authenticationTask = TlsStreamAuthenticator.AuthenticateAsClientAsync(
                clientTransport, clientOptions, cancellation.Token
            );

            await Task.Delay(100);
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await authenticationTask
            );

            Assert.False(clientTransport.CanRead || clientTransport.CanWrite);

            serverTransport.Dispose();
        }

        [Fact]
        public async Task AuthenticateAsServerAsync_WhenCancelled_DisposesTransport()
        {
            using X509Certificate2 originalCertificate = CertificateManager.Create(new CertificateOptions(
                    "file", "password",
                    "CN=Spotlight Test Server",
                    ["localhost"], [IPAddress.Loopback], TimeSpan.FromMinutes(10)
                )
            );
            using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12(
                originalCertificate.Export(X509ContentType.Pkcs12, "pwd"), "pwd"
            );

            using TcpServerTransport server = TcpServerTransportTests.CreateServer();
            server.Start();
            using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(5));
            Task<TcpClient> acceptTask = server.AcceptClientAsync(timeout.Token).AsTask();
            Stream clientTransport = (
                await TcpClientTransport.ConnectAsync(server.LocalEndpoint, cancellationToken: timeout.Token)
            ).GetStream();
            Stream serverTransport = (await acceptTask).GetStream();

            SslServerAuthenticationOptions serverOptions = new() { ServerCertificate = certificate };
            using CancellationTokenSource cancellation = new();

            Task<SslStream> authenticationTask = TlsStreamAuthenticator.AuthenticateAsServerAsync(
                serverTransport, serverOptions, cancellation.Token
            );

            await Task.Delay(100);
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await authenticationTask
            );

            Assert.False(serverTransport.CanRead || serverTransport.CanWrite);

            clientTransport.Dispose();
        }

        [Fact]
        public async Task AuthenticateAsClientAsync_WhenTransportIsNull_ThrowsArgumentNullException()
        {
            var options = new SslClientAuthenticationOptions { TargetHost = "localhost" };

            await Assert.ThrowsAsync<ArgumentNullException>(
                () => TlsStreamAuthenticator.AuthenticateAsClientAsync(
                    null!,
                    options
                )
            );
        }

        [Fact]
        public async Task AuthenticateAsServerAsync_WhenTransportIsNull_ThrowsArgumentNullException()
        {
            SslServerAuthenticationOptions options = new();

            await Assert.ThrowsAsync<ArgumentNullException>(
                () => TlsStreamAuthenticator.AuthenticateAsServerAsync(
                    null!,
                    options
                )
            );
        }
    }
}
