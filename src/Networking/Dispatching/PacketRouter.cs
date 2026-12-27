using Spotlight.Networking.Protocol;

namespace Spotlight.Networking.Dispatching
{
    public sealed class PacketRouter : IDisposable
    {
        private sealed class SubscriptionEntry(
            long id,
            Func<IPacket, PacketContext, CancellationToken, Task> callback
        )
        {
            public long Id { get; } = id;

            public Func<IPacket, PacketContext, CancellationToken, Task> Callback { get; } = callback;

            private int active = 1;

            public bool IsActive => Volatile.Read(ref active) == 1;

            public void Deactivate()
            {
                Interlocked.Exchange(ref active, 0);
            }
        }

        private readonly Lock @lock = new();

        private readonly Dictionary<Type, List<SubscriptionEntry>> subscriptions = [];

        private long nextSubscriptionId;
        private bool disposed;

        public IDisposable Subscribe<TPacket>(Func<TPacket, PacketContext, CancellationToken, Task> callback)
            where TPacket : IPacket
        {
            ArgumentNullException.ThrowIfNull(callback);
            if (typeof(TPacket).IsInterface || typeof(TPacket).IsAbstract)
                throw new ArgumentException("Provided Type should not be Interface or Abstract", nameof(TPacket));

            lock (@lock)
            {
                ObjectDisposedException.ThrowIf(disposed, this);

                long id = ++nextSubscriptionId;

                SubscriptionEntry entry = new(
                    id,
                    (packet, context, cancellationToken) =>
                        callback((TPacket)packet, context, cancellationToken)
                );
                Type packetType = typeof(TPacket);

                if (!subscriptions.TryGetValue(packetType, out List<SubscriptionEntry>? entries))
                {
                    entries = [];
                    subscriptions.Add(packetType, entries);
                }
                entries.Add(entry);

                return new Subscription(this, packetType, id);
            }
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

            return Subscribe<TPacket>(
                (packet, _, _) =>
                {
                    callback(packet);
                    return Task.CompletedTask;
                }
            );
        }

        public async Task DispatchAsync(
            IPacket packet,
            PacketContext context,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentNullException.ThrowIfNull(packet);
            ArgumentNullException.ThrowIfNull(context);

            SubscriptionEntry[] entries;

            lock (@lock)
            {
                ObjectDisposedException.ThrowIf(disposed, this);

                if (!subscriptions.TryGetValue(packet.GetType(), out List<SubscriptionEntry>? registered))
                    return;

                entries = [.. registered];
            }

            List<Exception>? exceptions = null;

            foreach (SubscriptionEntry entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (!entry.IsActive) continue;

                try
                {
                    await entry.Callback(
                        packet,
                        context,
                        cancellationToken
                    ).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    exceptions ??= [];
                    exceptions.Add(exception);
                }
            }

            if (exceptions is not null)
            {
                throw new AggregateException(
                    $"One or more subscribers failed while handling {packet.GetType().Name}.",
                    exceptions
                );
            }
        }

        private void Unsubscribe(Type packetType, long id)
        {
            lock (@lock)
            {
                if (!subscriptions.TryGetValue(packetType, out var entries))
                    return;

                SubscriptionEntry? entry = entries.FirstOrDefault(entry => entry.Id == id);

                if (entry is null)
                    return;

                entry.Deactivate();
                entries.Remove(entry);

                if (entries.Count == 0)
                    subscriptions.Remove(packetType);
            }
        }

        public void Dispose()
        {
            lock (@lock)
            {
                if (disposed)
                    return;

                disposed = true;

                foreach (var entries in subscriptions.Values)
                {
                    foreach (SubscriptionEntry entry in entries)
                        entry.Deactivate();
                }

                subscriptions.Clear();
            }
        }

        private sealed class Subscription(
            PacketRouter router,
            Type packetType,
            long id
        ) : IDisposable
        {
            private PacketRouter? router = router;

            private readonly Type packetType = packetType;
            private readonly long id = id;

            public void Dispose()
            {
                Interlocked.Exchange(ref router, null)?
                    .Unsubscribe(packetType, id);
            }
        }
    }
}