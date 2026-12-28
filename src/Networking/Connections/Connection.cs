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
        private const int LENGTH_SIZE = sizeof(UInt32);
        private const UInt32 MAX_FRAME_SIZE = 1024 * 1024;
        private static readonly TimeSpan shutdownTimeout = TimeSpan.FromSeconds(5);
        private readonly byte[] lengthBuffer = new byte[LENGTH_SIZE];


        private readonly TcpClient tcpClient;
        private readonly SslStream secureStream;

        private readonly Lock closeLock = new();
        private Task? closeTask;
        private int state;

        private readonly SemaphoreSlim writeSemaphore = new(1, 1);
        private readonly SemaphoreSlim readSemaphore = new(1, 1);
        private readonly CancellationTokenSource cancelConnectionTokenSource = new();

        public Guid Id { get; } = Guid.NewGuid();
        public EndPoint? RemoteEndPoint { get; }
        public ConnectionState State => (ConnectionState)Volatile.Read(ref state);
        public bool IsConnected => State == ConnectionState.Connected;

        public TimeSpan FrameTimeout { get; set; } = TimeSpan.FromSeconds(30);
        public event Action<Exception>? HandlerFailed;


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

            RemoteEndPoint = tcpClient.Client.RemoteEndPoint;

            state = (int)ConnectionState.Connected;
        }

        public static async ValueTask<Connection> CreateAsServerAsync(
            TcpClient tcpClient,
            SslServerAuthenticationOptions authenticationOptions,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(tcpClient);
            ArgumentNullException.ThrowIfNull(authenticationOptions);

            SslStream secureStream = new(tcpClient.GetStream(), false);

            try
            {
                await secureStream.AuthenticateAsServerAsync(authenticationOptions, cancellationToken).ConfigureAwait(false);
                return new Connection(tcpClient, secureStream);
            }
            catch
            {
                await secureStream.DisposeAsync().ConfigureAwait(false);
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

            SslStream secureStream = new(tcpClient.GetStream(), false);

            try
            {
                await secureStream.AuthenticateAsClientAsync(authenticationOptions, cancellationToken).ConfigureAwait(false);
                return new Connection(tcpClient, secureStream);
            }
            catch
            {
                await secureStream.DisposeAsync().ConfigureAwait(false);
                tcpClient.Dispose();
                throw;
            }
        }

        public static async ValueTask<Connection> ConnectAsClientAsync(
            IPEndPoint endpoint, string? expectedFingerprint,
            CancellationToken cancellationToken = default)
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

        public Task CloseAsync(CancellationToken cancellationToken = default)
            => CloseOnceAsync(ConnectionState.Closing).WaitAsync(cancellationToken);
        public async ValueTask DisposeAsync()
            => await CloseAsync().ConfigureAwait(false);

        private Task FaultAsync()
            => CloseOnceAsync(ConnectionState.Faulted);

        private Task CloseOnceAsync(ConnectionState nextState)
        {
            lock (closeLock)
            {
                if (closeTask is null)
                {
                    Volatile.Write(ref state, (int)nextState);
                    closeTask = CloseCoreAsync(graceful: nextState == ConnectionState.Closing);
                }
                return closeTask;
            }
        }

        private async Task CloseCoreAsync(bool graceful)
        {
            try
            {
                await cancelConnectionTokenSource.CancelAsync().ConfigureAwait(false);

                if (graceful)
                    await TryShutdownTlsAsync().ConfigureAwait(false);

                await secureStream.DisposeAsync().ConfigureAwait(false);

                if (graceful)
                    Volatile.Write(ref state, (int)ConnectionState.Closed);
            }
            catch (Exception)
            {
                Volatile.Write(ref state, (int)ConnectionState.Faulted);
            }
            finally
            {
                tcpClient.Dispose();
            }
        }
        private async Task TryShutdownTlsAsync()
        {
            using CancellationTokenSource timeout = new(shutdownTimeout);

            try
            {
                await writeSemaphore.WaitAsync(timeout.Token).ConfigureAwait(false);

                try
                {
                    await secureStream.ShutdownAsync().WaitAsync(timeout.Token).ConfigureAwait(false);
                }
                finally
                {
                    writeSemaphore.Release();
                }
            }
            catch (Exception) { }
        }

        private void ThrowIfNotConnected()
        {
            if (!IsConnected)
                throw new InvalidOperationException("The connection is not connected.");
        }

        private static void ValidatePayloadLength(int length)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual((UInt32)length, MAX_FRAME_SIZE);
        }

        private async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken = default)
        {
            await writeSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfNotConnected();

                try
                {
                    await secureStream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    _ = FaultAsync();
                    throw;
                }
            }
            finally
            {
                writeSemaphore.Release();
            }
        }

        internal ValueTask WriteFrameAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ValidatePayloadLength(payload.Length);

            byte[] frame = new byte[LENGTH_SIZE + payload.Length];
            BinaryPrimitives.WriteUInt32BigEndian(frame, (UInt32)payload.Length);
            payload.CopyTo(frame.AsMemory(LENGTH_SIZE));

            return WriteAsync(frame, cancellationToken);
        }

        internal async ValueTask<byte[]?> ReadFrameAsync(CancellationToken cancellationToken = default)
        {
            await readSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfNotConnected();

                try
                {
                    int bytesRead = await secureStream
                        .ReadAsync(lengthBuffer.AsMemory(0, 1), cancellationToken)
                        .ConfigureAwait(false);

                    if (bytesRead == 0)
                    {
                        await CloseAsync().ConfigureAwait(false);
                        return null;
                    }

                    await secureStream
                        .ReadExactlyAsync(lengthBuffer.AsMemory(1), cancellationToken)
                        .ConfigureAwait(false);

                    UInt32 length = BinaryPrimitives.ReadUInt32BigEndian(lengthBuffer);

                    if (length == 0 || length >= MAX_FRAME_SIZE)
                        throw new InvalidFrameException($"Invalid frame length: {length} bytes.");

                    byte[] payload = new byte[length];
                    await secureStream
                        .ReadExactlyAsync(payload, cancellationToken)
                        .ConfigureAwait(false);

                    return payload;
                }
                catch
                {
                    _ = FaultAsync();
                    throw;
                }
            }
            finally
            {
                readSemaphore.Release();
            }
        }

        public async Task SendPacketAsync(IPacket packet, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(packet);

            ReadOnlyMemory<byte> frame = PacketSerializer.SerializeFrame(packet);
            ValidatePayloadLength(frame.Length - LENGTH_SIZE);

            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            await WriteAsync(frame, cancellationToken).ConfigureAwait(false);
        }

        public async Task<IPacket?> ReceivePacketAsync(CancellationToken cancellationToken = default)
        {
            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            byte[]? payload = await ReadFrameAsync(cts.Token).ConfigureAwait(false);

            return PacketSerializer.Deserialize(payload);
        }

        public async Task RunReceiveLoopAsync(PacketRouter router, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(router);

            using CancellationTokenSource cts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cancelConnectionTokenSource.Token);

            while (!cts.IsCancellationRequested)
            {
                IPacket? packet;

                try
                {
                    byte[]? payload = await ReadFrameAsync(cts.Token).ConfigureAwait(false);
                    packet = PacketSerializer.Deserialize(payload);
                }
                catch (Exception) when (!cancelConnectionTokenSource.IsCancellationRequested
                    && State is ConnectionState.Closed or ConnectionState.Closed)
                {
                    return;
                }

                if (packet is null) break;

                try
                {
                    await router
                        .DispatchAsync(packet, new PacketContext(Id, DateTime.UtcNow), cts.Token)
                        .ConfigureAwait(false);
                }
                catch (Exception exception) when (HandlerFailed is not null && !cts.IsCancellationRequested)
                {
                    HandlerFailed?.Invoke(exception);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
        }
    }
}
