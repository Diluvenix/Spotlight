namespace Spotlight.Networking.Protocol;

/// <summary>A frame or packet violates the protocol.</summary>
/// <param name="message">Description of the error.</param>
/// <param name="innerException">The underlying error, if any.</param>
public sealed class PacketProtocolException(string message, Exception? innerException = null)
    : Exception(message, innerException);
