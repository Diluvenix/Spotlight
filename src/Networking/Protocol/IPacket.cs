using Spotlight.Networking.Protocol.Packets;
using System.Text.Json.Serialization;

namespace Spotlight.Networking.Protocol;

/// <summary>Marker interface for everything that can be sent over a connection.</summary>
/// <remarks>
/// To add a packet, create a record implementing this interface and register it here with a
/// unique ID. Client and server must use the same version of this library.
/// </remarks>
// 0x0000: Reserved
// 0x0001 - 0x000F: Reserved for testing
[JsonDerivedType(typeof(TextMessagePacket), 0x0010)]
public interface IPacket;
