using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Security;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Connections;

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

    public Guid Id { get; } = Guid.NewGuid();
    public EndPoint? RemoteEndPoint { get; }
    public bool IsConnected => !closed.IsCancellationRequested;

    private Connection(TcpClient client, SslStream stream)
    {
        this.client = client;
        this.stream = stream;
        RemoteEndPoint = client.Client.RemoteEndPoint;
    }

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
                if (CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(actual),
                    Convert.FromHexString(expected ?? "")
                ))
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
                    .WaitAsync(IoTimeout).ConfigureAwait(false);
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

    private async Task<IPacket?> ReadPacketAsync(CancellationToken cancellationToken = default)
    {
        if (await stream.ReadAsync(frameHeader.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) == 0)
            return null;

        byte[] payload = await ReadPayloadAsync(cancellationToken).WaitAsync(IoTimeout).ConfigureAwait(false);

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


    public ValueTask DisposeAsync()
        => new(CloseAsync(graceful: true));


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
}
