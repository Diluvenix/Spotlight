namespace Spotlight.Networking.Protocol.Packets
{
    public sealed record TextMessagePacket(
        string Message
    ) : IPacket;
}
