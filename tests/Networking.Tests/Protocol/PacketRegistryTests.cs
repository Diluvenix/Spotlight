
using Spotlight.Networking.Protocol;

namespace Spotlight.Networking.Tests.Protocol
{
    public sealed class PacketRegistryTests
    {
        internal sealed record FirstTestPacket(string Message) : IPacket;
        internal sealed record SecondTestPacket(int Value) : IPacket;
        internal sealed record UnRegisteredTestPacket() : IPacket;

        static PacketRegistryTests()
        {
            PacketRegistry.Register<FirstTestPacket>(1);
            PacketRegistry.Register<SecondTestPacket>(2);
        }

        [Fact]
        public void Register_WithValidPacket_RegistersIdAndType()
        {
            Assert.Equal(1, PacketRegistry.GetId(typeof(FirstTestPacket)));
            Assert.Equal(typeof(FirstTestPacket), PacketRegistry.GetPacketType(1));
        }

        [Fact]
        public void Register_WithDuplicateId_Throws()
        {
            Assert.Throws<InvalidOperationException>(
                () => PacketRegistry.Register<UnRegisteredTestPacket>(1)
            );
        }

        [Fact]
        public void Register_WithDuplicatePacketType_Throws()
        {
            Assert.Throws<InvalidOperationException>(
                () => PacketRegistry.Register<FirstTestPacket>(0)
            );
        }

        [Fact]
        public void GetId_WithUnknownPacketType_Throws()
        {
            Assert.Throws<PacketProtocolException>(
                () => PacketRegistry.GetId(typeof(UnRegisteredTestPacket))
            );
        }

        [Fact]
        public void GetPacketType_WithUnknownId_Throws()
        {
            Assert.Throws<PacketProtocolException>(
                () => PacketRegistry.GetPacketType(0)
            );
        }
    }
}
