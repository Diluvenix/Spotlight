using System.Net;

namespace Spotlight.Networking.Transport
{
    internal readonly record struct TcpListenerOptions
    {
        internal IPEndPoint LocalEndpoint { get; }
        internal int Backlog { get; }
        internal bool NoDelay { get; }

        internal TcpListenerOptions(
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
