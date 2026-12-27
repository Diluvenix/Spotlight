using Spotlight.Networking.Security;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace Spotlight.Networking.Connections
{
    public sealed class Connection : IAsyncDisposable
    {
        private readonly TcpClient tcpClient;
        private readonly SslStream secureStream;
        
        private readonly Lock closeLock = new();
        private Task? closeTask;

        private int state;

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

        public Task CloseAsync()
        {
            async Task CloseCoreAsync()
            {
                if (State != ConnectionState.Connected) return;

                Volatile.Write(ref state, (int)ConnectionState.Closing);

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
                closeTask ??= CloseCoreAsync();
                return closeTask;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await CloseAsync().ConfigureAwait(false);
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

        public static async ValueTask<Connection> CreateAsClientAsync(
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
    }
}
