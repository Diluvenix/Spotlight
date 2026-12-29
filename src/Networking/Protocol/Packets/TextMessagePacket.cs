namespace Spotlight.Networking.Protocol.Packets;

/// <summary>A plain text message.</summary>
/// <param name="Message">The text.</param>
public sealed record TextMessagePacket(string Message) : IPacket;
