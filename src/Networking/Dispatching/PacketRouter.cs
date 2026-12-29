using Spotlight.Networking.Connections;
using Spotlight.Networking.Protocol;

namespace Spotlight.Networking.Dispatching;

/// <summary>Distributes received packets to the handlers subscribed to their type.</summary>
/// <remarks>
/// Thread-safe. A router can be shared by several connections; handlers can then run concurrently.
/// Handlers of one packet type are called in the order of their subscription.
/// </remarks>
/// <param name="onHandlerError">
/// Receives exceptions thrown by handlers. The remaining handlers and the receive loop continue.
/// This callback should not throw.
/// </param>
public sealed class PacketRouter(Action<Exception> onHandlerError)
{
    private readonly Lock gate = new();
    private readonly Dictionary<Type, Handler[]> handlers = [];
    private delegate Task Handler(IPacket packet, Connection connection, CancellationToken cancellationToken);

    /// <summary>Subscribes a synchronous handler.</summary>
    /// <typeparam name="TPacket">The concrete packet type to receive.</typeparam>
    /// <param name="callback">Called for every received packet of this type.</param>
    /// <returns>Dispose it to unsubscribe. This takes effect from the next packet.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="callback"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><typeparamref name="TPacket"/> is an interface or abstract.</exception>
    public IDisposable Subscribe<TPacket>(Action<TPacket> callback)
        where TPacket : IPacket
    {
        ArgumentNullException.ThrowIfNull(callback);
        return Subscribe<TPacket>((packet, _, _) => { callback(packet); return Task.CompletedTask; });
    }

    /// <summary>Subscribes an asynchronous handler.</summary>
    /// <typeparam name="TPacket">The concrete packet type to receive.</typeparam>
    /// <param name="callback">Called and awaited for every received packet of this type.</param>
    /// <returns>Dispose it to unsubscribe. This takes effect from the next packet.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="callback"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><typeparamref name="TPacket"/> is an interface or abstract.</exception>
    public IDisposable Subscribe<TPacket>(Func<TPacket, Task> callback)
        where TPacket : IPacket
    {
        ArgumentNullException.ThrowIfNull(callback);
        return Subscribe<TPacket>((packet, _, _) => callback(packet));
    }

    /// <summary>
    /// Subscribes an asynchronous handler that also gets the sending connection, for example to reply.
    /// </summary>
    /// <typeparam name="TPacket">The concrete packet type to receive.</typeparam>
    /// <param name="callback">
    /// Gets the packet, the connection it arrived on and a token canceled when receiving stops.
    /// </param>
    /// <returns>Dispose it to unsubscribe. This takes effect from the next packet.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="callback"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><typeparamref name="TPacket"/> is an interface or abstract.</exception>
    public IDisposable Subscribe<TPacket>(Func<TPacket, Connection, CancellationToken, Task> callback)
        where TPacket : IPacket
    {
        ArgumentNullException.ThrowIfNull(callback);
        Type type = typeof(TPacket);
        if (type.IsAbstract)
            throw new ArgumentException("A concrete packet type is required.", nameof(TPacket));

        Handler handler = (packet, connection, token) => callback((TPacket)packet, connection, token);

        lock (gate)
            handlers[type] = [.. handlers.GetValueOrDefault(type, []), handler];

        return new Subscription(() =>
        {
            lock (gate)
                handlers[type] = [.. handlers[type].Where(other => other != handler)];
        });
    }

    internal async Task DispatchAsync(
        IPacket packet, Connection connection, CancellationToken cancellationToken)
    {
        Handler[]? current;

        lock (gate)
            handlers.TryGetValue(packet.GetType(), out current);

        foreach (Handler handler in current ?? [])
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                await handler(packet, connection, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
            {
                onHandlerError(exception);
            }
        }
    }

    private sealed class Subscription(Action unsubscribe) : IDisposable
    {
        public void Dispose() => unsubscribe();
    }
}
