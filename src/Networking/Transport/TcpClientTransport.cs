using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Transport
{
    internal static class TcpClientTransport
    {
        internal static async ValueTask<TcpClient> ConnectAsync(
            IPEndPoint remoteEndpoint,
            bool noDelay = true,
            CancellationToken cancellationToken = default)
        {
            TcpClient client = new()
            {
                NoDelay = noDelay
            };

            try
            {
                await client.ConnectAsync(remoteEndpoint, cancellationToken).ConfigureAwait(false);
                return client;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }
    }
}
