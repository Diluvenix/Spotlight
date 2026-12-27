namespace Spotlight.Networking.Protocol
{
    public sealed class PacketProtocolException : Exception
    {
        public PacketProtocolException(string message) : base(message) { }

        public PacketProtocolException(string message, Exception innerException) 
            : base(message, innerException) { }
    }
}