namespace Spotlight.Networking.Dispatching
{
    public sealed class PacketContext(Guid connectionGuid, DateTime timestamp)
    {
        public Guid ConnectionGuid { get; } = connectionGuid;
        public DateTime Timestamp { get; } = timestamp;
    }
}