using System.Net;

namespace Spotlight.Networking.Transport
{
    internal readonly record struct TcpListenerOptions
    {
        public IPEndPoint LocalEndpoint { get; }
        public int Backlog { get; }
        public bool NoDelay { get; }

        public TcpListenerOptions(
            IPEndPoint localEndpoint, 
            int backlog = int.MaxValue, 
            bool noDelay = true)
        {
            ArgumentNullException.ThrowIfNull(localEndpoint);

            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(backlog);

            LocalEndpoint = new(
                localEndpoint.Address,
                localEndpoint.Port
            );

            Backlog = backlog;
            NoDelay = noDelay;
        }
    }
}
