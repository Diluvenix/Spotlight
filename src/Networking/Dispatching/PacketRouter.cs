using Spotlight.Networking.Connections;
using Spotlight.Networking.Protocol;

namespace Spotlight.Networking.Dispatching;

public sealed class PacketRouter(Action<Exception> onHandlerError)
{
    private delegate Task Handler(IPacket packet, Connection connection, CancellationToken cancellationToken);
    private readonly Lock gate = new();

    private readonly Dictionary<Type, Handler[]> handlers = [];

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

    public IDisposable Subscribe<TPacket>(Func<TPacket, Task> callback)
        where TPacket : IPacket
    {
        ArgumentNullException.ThrowIfNull(callback);
        return Subscribe<TPacket>((packet, _, _) => callback(packet));
    }

    public IDisposable Subscribe<TPacket>(Action<TPacket> callback)
        where TPacket : IPacket
    {
        ArgumentNullException.ThrowIfNull(callback);
        return Subscribe<TPacket>((packet, _, _) => { callback(packet); return Task.CompletedTask; });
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
