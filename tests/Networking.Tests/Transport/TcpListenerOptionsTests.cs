using Spotlight.Networking.Transport;
using System.Net;

namespace Spotlight.Networking.Tests.Transport
{
    public class TcpListenerOptionsTests
    {
        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        public void Constructor_InvalidBacklog_Throws(int backlog)
        {
            IPEndPoint endpoint = new(IPAddress.Loopback, 0);

            Assert.Throws<ArgumentOutOfRangeException>(
                () => new TcpListenerOptions(endpoint, backlog)
            );
        }
    }
}
