using System.Net;
using System.Net.Sockets;

namespace Spotlight.Networking.Transport
{
    internal sealed class TcpServerTransport(TcpListenerOptions listenerOptions) : IDisposable
    {
        private readonly TcpListenerOptions listenerOptions = listenerOptions;
        private readonly TcpListener listener = new(listenerOptions.LocalEndpoint);
        private readonly CancellationTokenSource shutdown = new();
        private readonly Lock lifecycleLock = new();
        private TransportState state = TransportState.Created;

        internal IPEndPoint LocalEndpoint
        {
            get
            {
                if (state != TransportState.Running)
                    throw new InvalidOperationException("The TCP server is not running.");
                return (IPEndPoint)listener.LocalEndpoint;
            }
        }
        internal TransportState State
        {
            get
            {
                lock (lifecycleLock)
                    return state;
            }
        }

        internal void Start()
        {
            lock (lifecycleLock)
            {
                ObjectDisposedException.ThrowIf(state == TransportState.Disposed, this);

                if (state != TransportState.Created)
                    throw new InvalidOperationException("The TCP server is already running.");

                listener.Start(listenerOptions.Backlog);
                state = TransportState.Running;
            }
        }

        internal async ValueTask<TcpClient> AcceptClientAsync(CancellationToken cancellationToken = default)
        {
            lock (lifecycleLock)
            {
                ObjectDisposedException.ThrowIf(state == TransportState.Disposed, this);

                if (state != TransportState.Running)
                    throw new InvalidOperationException("The TCP server is not running.");
            }

            using CancellationTokenSource linkedTokenSource = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, shutdown.Token
            );

            TcpClient client = await listener.AcceptTcpClientAsync(linkedTokenSource.Token).ConfigureAwait(false);
            client.NoDelay = listenerOptions.NoDelay;

            return client;
        }
        private void StopInternal()
        {
            ObjectDisposedException.ThrowIf(state == TransportState.Disposed, this);

            if (state != TransportState.Running)
                return;

            state = TransportState.Stopping;
            shutdown.Cancel();
            listener.Stop();
            state = TransportState.Stopped;
        }

        internal void Stop()
        {
            lock (lifecycleLock)
            {
                StopInternal();
            }
        }

        public void Dispose()
        {
            lock (lifecycleLock)
            {
                if (state == TransportState.Disposed)
                    return;

                StopInternal();

                listener.Dispose();
                shutdown.Dispose();

                state = TransportState.Disposed;
            }
        }
    }
}
