using Spotlight.Networking.Protocol.Packets;

namespace Spotlight.Networking.Protocol
{
    internal static class PacketRegistry
    {
        private static readonly Dictionary<UInt16, Type> typesById = [];
        private static readonly Dictionary<Type, UInt16> idsByType = [];

        static PacketRegistry()
        {
            // 0x0000: Reserved
            // 0x0001 - 0x000F: Reserved for testing
            Register<TextMessagePacket>(0x0010);
        }

        internal static void Register<TPacket>(UInt16 id) where TPacket : IPacket
        {
            Type packetType = typeof(TPacket);

            if (typesById.ContainsKey(id))
                throw new InvalidOperationException($"Packet ID {id} is already registered.");
            if (idsByType.ContainsKey(packetType))
                throw new InvalidOperationException($"Packet type '{packetType.Name}' is already registered.");

            typesById.Add(id, packetType);
            idsByType.Add(packetType, id);
        }

        internal static UInt16 GetId(Type packetType)
        {
            ArgumentNullException.ThrowIfNull(packetType);

            if (!idsByType.TryGetValue(packetType, out UInt16 id))
                throw new PacketProtocolException($"Packet type '{packetType.Name}' is not registered.");

            return id;
        }

        internal static Type GetPacketType(UInt16 id)
        {
            if (!typesById.TryGetValue(id, out Type? packetType))
                throw new PacketProtocolException($"Packet id '{id}' is not registered.");

            return packetType;
        }
    }
}