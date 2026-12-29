using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Connections;

/// <summary>Accepts incoming TLS connections on the server.</summary>
public sealed class ConnectionListener : IDisposable
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);
    private readonly TcpListener listener;
    private readonly X509Certificate2 certificate;

    /// <summary>Creates the listener and immediately starts listening.</summary>
    /// <param name="endPoint">Local address and port. Port 0 selects a free port.</param>
    /// <param name="certificate">
    /// Server certificate with private key, see <c>CertificateManager.LoadOrCreate</c>.
    /// The listener does not dispose it.
    /// </param>
    /// <exception cref="ArgumentNullException">An argument is <see langword="null"/>.</exception>
    /// <exception cref="SocketException">The end point cannot be used, for example because the port is taken.</exception>
    public ConnectionListener(IPEndPoint endPoint, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        this.certificate = certificate;
        listener = new TcpListener(endPoint);
        listener.Start();
    }

    /// <summary>The address and port the listener is bound to.</summary>
    public IPEndPoint LocalEndPoint => (IPEndPoint)listener.LocalEndpoint;

    /// <summary>Accepts clients until the token is canceled or the listener is disposed.</summary>
    /// <remarks>
    /// <para>
    /// Every client gets its own task, so a slow client does not block others. The TLS handshake
    /// is limited to 10 seconds.
    /// </para>
    /// <para>
    /// Canceling does not wait for running connection handlers to finish.
    /// </para>
    /// </remarks>
    /// <param name="handleConnection">
    /// Called for each authenticated client, typically calling <see cref="Connection.RunAsync"/>.
    /// The connection is disposed when the returned task completes.
    /// </param>
    /// <param name="onError">
    /// Receives errors from accepting, handshakes and handlers. May be called concurrently.
    /// </param>
    /// <param name="cancellationToken">Stops accepting and is passed to every handler.</param>
    /// <exception cref="ArgumentNullException">A delegate is <see langword="null"/>.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    public async Task RunAsync(
        Func<Connection, CancellationToken, Task> handleConnection,
        Action<Exception> onError,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handleConnection);
        ArgumentNullException.ThrowIfNull(onError);

        while (true)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                _ = ServeAsync(client, handleConnection, onError, cancellationToken);
            }
            catch (SocketException exception) when (!cancellationToken.IsCancellationRequested
                && exception.SocketErrorCode != SocketError.OperationAborted)
            {
                onError(exception);
                await Task.Delay(100, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Stops listening. Established connections are not closed.</summary>
    public void Dispose()
        => listener.Dispose();

    private async Task ServeAsync(
        TcpClient client,
        Func<Connection, CancellationToken, Task> handleConnection,
        Action<Exception> onError,
        CancellationToken cancellationToken = default)
    {
        try
        {
            client.NoDelay = true;
            Connection connection;

            using (CancellationTokenSource timeout =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeout.CancelAfter(HandshakeTimeout);
                connection = await Connection.AcceptAsync(client, certificate, timeout.Token)
                    .ConfigureAwait(false);
            }

            try
            {
                await handleConnection(connection, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
        }
        catch (SocketException exception) when (!cancellationToken.IsCancellationRequested
            && exception.SocketErrorCode != SocketError.OperationAborted)
        {
            onError(exception);
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            onError(exception);
            throw;
        }
        finally
        {
            client.Dispose();
        }
    }
}
