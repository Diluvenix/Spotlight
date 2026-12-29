using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Security;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Connections;

/// <summary>
/// A TLS-encrypted, packet-based connection between a client and a server.
/// </summary>
/// <remarks>
/// <para>
/// Clients create a connection with <see cref="ConnectAsync"/>. Servers receive connections
/// from a <see cref="ConnectionListener"/>.
/// </para>
/// <para>
/// Call <see cref="RunAsync"/> on both sides, even if one side only sends. It is the only way to
/// receive packets and to notice that the peer has disconnected.
/// </para>
/// <para>A closed connection cannot be reopened.</para>
/// </remarks>
public sealed class Connection : IAsyncDisposable
{
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(30);

    private readonly TcpClient client;
    private readonly SslStream stream;
    private readonly SemaphoreSlim writeLock = new(1, 1);
    private readonly CancellationTokenSource closed = new();
    private readonly Lock closeLock = new();
    private readonly byte[] frameHeader = new byte[PacketSerializer.LENGTH_SIZE];
    private Task? closeTask = null;
    private int isRecieverRunning = 0;

    private Connection(TcpClient client, SslStream stream)
    {
        this.client = client;
        this.stream = stream;
        RemoteEndPoint = client.Client.RemoteEndPoint;
    }

    /// <summary>Locally generated identifier. It is not transmitted to the peer.</summary>
    public Guid Id { get; } = Guid.NewGuid();

    /// <summary>Whether the connection has not been closed yet.</summary>
    /// <remarks>A disconnect by the peer is only detected while <see cref="RunAsync"/> is running.</remarks>
    public bool IsConnected => !closed.IsCancellationRequested;

    /// <summary>Network address of the peer.</summary>
    public EndPoint? RemoteEndPoint { get; }

    /// <summary>
    /// Connects to a server and authenticates it by the fingerprint of its certificate.
    /// </summary>
    /// <param name="endPoint">Address and port of the server.</param>
    /// <param name="expectedFingerprint">
    /// The pinned SHA-256 fingerprint, or <see langword="null"/> if the server is not trusted yet.
    /// With <see langword="null"/> the call always fails and reports the server's fingerprint.
    /// Certificate name, chain and expiry date are not checked.
    /// </param>
    /// <param name="cancellationToken">Cancels connecting. Use it to apply a timeout.</param>
    /// <returns>The established connection. The caller must dispose it.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="endPoint"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="expectedFingerprint"/> is not a SHA-256 fingerprint.</exception>
    /// <exception cref="UntrustedCertificateException">
    /// The fingerprint is unknown or differs. Ask the user, store it and connect again.
    /// </exception>
    /// <exception cref="SocketException">The server could not be reached.</exception>
    /// <exception cref="AuthenticationException">The TLS handshake failed for another reason.</exception>
    /// <exception cref="IOException">The connection was lost during the handshake.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public static async Task<Connection> ConnectAsync(
        IPEndPoint endPoint, string? expectedFingerprint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        string? expected = expectedFingerprint is null
            ? null : CertificateFingerprint.Normalize(expectedFingerprint);
        string? rejected = null;

        SslClientAuthenticationOptions options = new()
        {
            TargetHost = endPoint.Address.ToString(),
            RemoteCertificateValidationCallback = (_, certificate, _, _) =>
            {
                if (certificate is not X509Certificate2 serverCertificate)
                    return false;

                string actual = CertificateFingerprint.Calculate(serverCertificate);
                if (expected is not null && actual == expected)
                    return true;

                rejected = actual;
                return false;
            }
        };

        TcpClient client = new(endPoint.AddressFamily) { NoDelay = true };

        try
        {
            await client.ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
            return await AuthenticateAsync(
                client, stream => stream.AuthenticateAsClientAsync(options, cancellationToken)
            ).ConfigureAwait(false);
        }
        catch (AuthenticationException exception) when (rejected is not null)
        {
            client.Dispose();
            throw new UntrustedCertificateException(rejected, exception);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Receives packets and passes them to the router until the connection ends.
    /// The connection is always closed when this method completes.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The method completes normally when either side closes the connection, or when a failed
    /// <see cref="SendAsync"/> has closed it. In the latter case only the sender sees the error.
    /// </para>
    /// <para>
    /// Handlers run one after another. The next packet is read only after all handlers of the
    /// current packet have completed, so long-running work delays receiving.
    /// </para>
    /// </remarks>
    /// <param name="router">Router holding the packet handlers.</param>
    /// <param name="cancellationToken">Stops receiving and closes the connection.</param>
    /// <exception cref="ArgumentNullException"><paramref name="router"/> is <see langword="null"/>.</exception>
    /// <exception cref="ObjectDisposedException">The connection is already closed.</exception>
    /// <exception cref="InvalidOperationException">This method is already running.</exception>
    /// <exception cref="PacketProtocolException">The peer sent an invalid frame or packet.</exception>
    /// <exception cref="IOException">The connection was lost.</exception>
    /// <exception cref="TimeoutException">A started frame was not completed within 30 seconds.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public async Task RunAsync(PacketRouter router, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(router);
        ObjectDisposedException.ThrowIf(!IsConnected, this);

        if (Interlocked.Exchange(ref isRecieverRunning, 1) == 1)
            throw new InvalidOperationException("The connection is already receiving.");

        using CancellationTokenSource linked =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, closed.Token);

        try
        {
            while (await ReadPacketAsync(linked.Token).ConfigureAwait(false) is { } packet)
                await router.DispatchAsync(packet, this, linked.Token).ConfigureAwait(false);
        }
        catch (Exception) when (!IsConnected && !cancellationToken.IsCancellationRequested)
        { }
        catch
        {
            _ = CloseAsync(graceful: false);
            throw;
        }
        finally
        {
            await DisposeAsync().ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <summary>Sends a packet to the peer.</summary>
    /// <remarks>
    /// Safe to call from multiple threads. Concurrent packets are sent one at a time.
    /// If writing fails, times out or is canceled midway, the connection is closed.
    /// </remarks>
    /// <param name="packet">A packet type registered on <see cref="IPacket"/>.</param>
    /// <param name="cancellationToken">
    /// Cancels sending. Canceling while still waiting for other sends keeps the connection open.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="packet"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">The packet type is not registered.</exception>
    /// <exception cref="PacketProtocolException">The serialized packet is larger than 1 MiB.</exception>
    /// <exception cref="ObjectDisposedException">The connection is closed.</exception>
    /// <exception cref="IOException">The connection was lost.</exception>
    /// <exception cref="TimeoutException">The peer did not accept the data within 30 seconds.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public async Task SendAsync(IPacket packet, CancellationToken cancellationToken = default)
    {
        ReadOnlyMemory<byte> frame = PacketSerializer.Serialize(packet);

        await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            ObjectDisposedException.ThrowIf(!IsConnected, this);
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                await stream.WriteAsync(frame, cancellationToken).AsTask()
                    .WaitAsync(IoTimeout, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                _ = CloseAsync(graceful: false);
                throw;
            }
        }
        finally
        {
            writeLock.Release();
        }
    }

    /// <summary>Closes the connection and releases its resources.</summary>
    /// <remarks>
    /// Performs a TLS shutdown if possible. Safe to call more than once and from within a handler.
    /// </remarks>
    public ValueTask DisposeAsync()
        => new(CloseAsync(graceful: true));

    internal static Task<Connection> AcceptAsync(
        TcpClient client, X509Certificate2 certificate, CancellationToken cancellationToken = default)
    {
        SslServerAuthenticationOptions options = new() { ServerCertificate = certificate };

        return AuthenticateAsync(
            client,
            stream => stream.AuthenticateAsServerAsync(options, cancellationToken)
        );
    }

    private static async Task<Connection> AuthenticateAsync(
        TcpClient client, Func<SslStream, Task> authenticate)
    {
        SslStream stream = new(client.GetStream());

        try
        {
            await authenticate(stream).ConfigureAwait(false);
            return new Connection(client, stream);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private Task CloseAsync(bool graceful)
    {
        lock (closeLock)
            return closeTask ??= CloseCoreAsync(graceful);
    }

    private async Task CloseCoreAsync(bool graceful)
    {
        try
        {
            Task cancellation = closed.CancelAsync();

            if (graceful && await writeLock.WaitAsync(IoTimeout).ConfigureAwait(false))
            {
                try
                {
                    await stream.ShutdownAsync().WaitAsync(IoTimeout).ConfigureAwait(false);
                }
                finally
                {
                    writeLock.Release();
                }
            }

            await cancellation.ConfigureAwait(false);
        }
        catch (Exception) { }
        finally
        {
            client.Dispose();
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task<IPacket?> ReadPacketAsync(CancellationToken cancellationToken = default)
    {
        if (await stream.ReadAsync(frameHeader.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) == 0)
            return null;

        byte[] payload = await ReadPayloadAsync(cancellationToken)
            .WaitAsync(IoTimeout, CancellationToken.None).ConfigureAwait(false);

        return PacketSerializer.Deserialize(payload);
    }

    private async Task<byte[]> ReadPayloadAsync(CancellationToken cancellationToken = default)
    {
        await stream.ReadExactlyAsync(frameHeader.AsMemory(1), cancellationToken).ConfigureAwait(false);

        int length = BinaryPrimitives.ReadInt32BigEndian(frameHeader);
        if (length is <= 0 or > PacketSerializer.MAX_PAYLOAD_SIZE)
            throw new PacketProtocolException($"Invalid frame length: {length} bytes.");

        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);

        return payload;
    }
}
