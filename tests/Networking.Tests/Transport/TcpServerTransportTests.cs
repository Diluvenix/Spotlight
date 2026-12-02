using Spotlight.Networking.Transport;
using System.Net;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpServerTransportTests
    {
        internal static TcpServerTransport CreateServer()
        {
            TcpListenerOptions options = new(
                new IPEndPoint(IPAddress.Loopback, 0),
                int.MaxValue,
                true
            );

            return new TcpServerTransport(options);
        }
    }
}
