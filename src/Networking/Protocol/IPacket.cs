using Spotlight.Networking.Protocol.Packets;
using System.Text.Json.Serialization;

namespace Spotlight.Networking.Protocol;

// 0x0000: Reserved
// 0x0001 - 0x000F: Reserved for testing
[JsonDerivedType(typeof(TextMessagePacket), 0x0010)]
public interface IPacket;
