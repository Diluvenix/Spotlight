using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Connections;

public sealed class ConnectionListener : IDisposable
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);

    private readonly TcpListener listener;
    private readonly X509Certificate2 certificate;

    public IPEndPoint LocalEndPoint => (IPEndPoint)listener.LocalEndpoint;

    public ConnectionListener(IPEndPoint endPoint, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        this.certificate = certificate;
        listener = new TcpListener(endPoint);
        listener.Start();
    }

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

    public void Dispose()
        => listener.Dispose();
}
