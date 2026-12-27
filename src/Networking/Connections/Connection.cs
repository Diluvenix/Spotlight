using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Security;
using Spotlight.Networking.Transport;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Connections
{
    public sealed class Connection : IAsyncDisposable
    {
        private const UInt32 MAX_FRAME_SIZE = 1024 * 1024;

        private readonly TcpClient tcpClient;
        private readonly SslStream secureStream;

        private readonly Lock closeLock = new();
        private Task? closeTask;

        private int state;

        private readonly SemaphoreSlim writeFrameSemaphore = new(1, 1);
        private readonly SemaphoreSlim readFrameSemaphore = new(1, 1);
        private readonly CancellationTokenSource cancelConnectionTokenSource = new();

        public Guid Id { get; }
        public EndPoint? RemoteEndPoint { get; }
        public ConnectionState State => (ConnectionState)Volatile.Read(ref state);
        public bool IsConnected => State == ConnectionState.Connected;


        private Connection(TcpClient tcpClient, SslStream secureStream)
        {
            if (!secureStream.IsAuthenticated || !secureStream.IsEncrypted)
            {
                throw new ArgumentException(
                    "The stream must be authenticated and encrypted.", nameof(secureStream)
                );
            }

            this.tcpClient = tcpClient;
            this.secureStream = secureStream;

            Id = Guid.NewGuid();
            RemoteEndPoint = tcpClient.Client.RemoteEndPoint;

            state = (int)ConnectionState.Connected;
        }

        public Task CloseAsync(CancellationToken cancellationToken = default)
        {
            async Task CloseCoreAsync(CancellationToken cancellationToken = default)
            {
                if (Interlocked.CompareExchange(ref state, (int)ConnectionState.Closing, (int)ConnectionState.Connected)
                    != (int)ConnectionState.Connected)
                    return;

                cancelConnectionTokenSource.Cancel();

                try
                {
                    await secureStream.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (IOException) { }

                try
                {
                    await secureStream.DisposeAsync().ConfigureAwait(false);
                    Volatile.Write(ref state, (int)ConnectionState.Closed);
                }
                catch
                {
                    Volatile.Write(ref state, (int)ConnectionState.Faulted);
                    throw;
                }
                finally
                {
                    tcpClient.Dispose();
                }
            }

            lock (closeLock)
            {
                closeTask ??= CloseCoreAsync(cancellationToken);
                return closeTask;
            }
        }

        public async ValueTask DisposeAsync()
        {
            using CancellationTokenSource cts = new(TimeSpan.FromSeconds(10));
            await CloseAsync(cts.Token).ConfigureAwait(false);
        }

        public static async ValueTask<Connection> CreateAsServerAsync(
            TcpClient tcpClient,
            SslServerAuthenticationOptions authenticationOptions,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(tcpClient);
            ArgumentNullException.ThrowIfNull(authenticationOptions);

            SslStream? secureStream = null;

            try
            {
                secureStream = await TlsStreamAuthenticator.AuthenticateAsServerAsync(
                    tcpClient.GetStream(), authenticationOptions, cancellationToken
                ).ConfigureAwait(false);

                return new Connection(tcpClient, secureStream);
            }
            catch
            {
                if (secureStream is not null)
                {
                    try
                    {
                        await secureStream.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                }

                tcpClient.Dispose();
                throw;
            }
        }

        internal static async ValueTask<Connection> CreateAsClientAsync(
            TcpClient tcpClient,
            SslClientAuthenticationOptions authenticationOptions,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(tcpClient);
            ArgumentNullException.ThrowIfNull(authenticationOptions);

            SslStream? secureStream = null;

            try
            {
                secureStream = await TlsStreamAuthenticator.AuthenticateAsClientAsync(
                    tcpClient.GetStream(), authenticationOptions, cancellationToken
                ).ConfigureAwait(false);

                return new Connection(tcpClient, secureStream);
            }
            catch
            {
                if (secureStream is not null)
                {
                    try
                    {
                        await secureStream.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                }

                tcpClient.Dispose();
                throw;
            }
        }

        public static async ValueTask<Connection> ConnectAsClientAsync(
            IPEndPoint endpoint, string? expectedFingerprint, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(endpoint);

            string? expected = expectedFingerprint is null
                ? null
                : CertificateFingerprint.Normalize(expectedFingerprint);
            string? rejected = null;

            SslClientAuthenticationOptions options = new()
            {
                TargetHost = endpoint.Address.ToString(),
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    if (certificate is not X509Certificate2 serverCertificate)
                        return false;

                    if (expected is not null && CertificateFingerprint.Matches(serverCertificate, expected))
                        return true;

                    rejected = CertificateFingerprint.Calculate(serverCertificate);
                    return false;
                }
            };

            TcpClient tcpClient = await TcpClientTransport.ConnectAsync(
                endpoint, cancellationToken: cancellationToken).ConfigureAwait(false);

            try
            {
                return await CreateAsClientAsync(tcpClient, options, cancellationToken).ConfigureAwait(false);
            }
            catch (AuthenticationException exception) when (rejected is not null)
            {
                throw new UntrustedCertificateException(rejected, exception);
            }
        }

        internal async ValueTask WriteFrameAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ArgumentOutOfRangeException.ThrowIfZero(payload.Length);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual((UInt32)payload.Length, MAX_FRAME_SIZE);

            byte[] lengthData = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(lengthData, (UInt32)payload.Length);

            await writeFrameSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();
            if (!IsConnected) throw new InvalidOperationException("Cannot write frame to an unconnected connection");

            try
            {
                await secureStream.WriteAsync(lengthData, cancellationToken).ConfigureAwait(false);
                await secureStream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (IsConnected)
                {
                    await CloseAsync().ConfigureAwait(false);
                    Volatile.Write(ref state, (int)ConnectionState.Faulted);
                }

                throw;
            }
            catch
            {
                await CloseAsync().ConfigureAwait(false);
                Volatile.Write(ref state, (int)ConnectionState.Faulted);

                throw;
            }
            finally
            {
                writeFrameSemaphore.Release();
            }
        }

        internal async ValueTask<byte[]?> ReadFrameAsync(CancellationToken cancellationToken = default)
        {
            byte[] lengthBytes = new byte[4];

            await readFrameSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();
            if (!IsConnected) throw new InvalidOperationException("Cannot read frame from an unconnected connection");

            try
            {
                int bytesRead = await secureStream.ReadAsync(lengthBytes.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0) return null;

                await secureStream.ReadExactlyAsync(lengthBytes.AsMemory(1, 3), cancellationToken).ConfigureAwait(false);
                UInt32 length = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
                if (length == 0 || length >= MAX_FRAME_SIZE)
                    throw new InvalidFrameException($"Invalid frame length: {length} bytes.");

                byte[] payload = new byte[checked((int)length)];
                await secureStream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);

                return payload;
            }
            catch (OperationCanceledException)
            {
                if (IsConnected)
                {
                    await CloseAsync().ConfigureAwait(false);
                    Volatile.Write(ref state, (int)ConnectionState.Faulted);
                }

                throw;
            }
            catch
            {
                await CloseAsync().ConfigureAwait(false);
                Volatile.Write(ref state, (int)ConnectionState.Faulted);

                throw;
            }
            finally
            {
                readFrameSemaphore.Release();
            }
        }

        public async Task SendPacketAsync(IPacket packet, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(packet);

            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            byte[] payload = PacketSerializer.Serialize(packet);
            await WriteFrameAsync(payload, cts.Token).ConfigureAwait(false);
        }

        public async Task<IPacket?> ReceivePacketAsync(CancellationToken cancellationToken = default)
        {
            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            byte[]? payload = await ReadFrameAsync(cts.Token).ConfigureAwait(false);

            if (payload is null) return null;
            return PacketSerializer.Deserialize(payload);
        }

        public async Task RunReceiveLoopAsync(PacketRouter router, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(router);

            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            while (!cts.IsCancellationRequested)
            {
                IPacket? packet =
                    await ReceivePacketAsync(cancellationToken).ConfigureAwait(false);

                if (packet is null)
                    break;

                PacketContext context = new(Id, DateTime.UtcNow);

                await router.DispatchAsync(packet, context, cts.Token).ConfigureAwait(false);
            }
        }
    }
}
