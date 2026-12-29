namespace Spotlight.Networking.Protocol;

public sealed class PacketProtocolException(string message, Exception? innerException = null)
    : Exception(message, innerException);
