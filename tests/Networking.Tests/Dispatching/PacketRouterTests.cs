
using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;

namespace Spotlight.Networking.Tests.Dispatching
{
    public sealed class PacketRouterTests
    {
        private sealed record TestPacket(string Message) : IPacket;

        private sealed record AnotherTestPacket(int Value) : IPacket;

        private static PacketContext CreatePacketContext()
        {
            return new PacketContext(Guid.Empty, DateTime.UtcNow);
        }

        [Fact]
        public async Task DispatchAsync_WithOneSubscriber_InvokesCallback()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            TestPacket? received = null;

            using IDisposable subscription =
                router.Subscribe<TestPacket>(packet => received = packet);

            var expected = new TestPacket("Hello");

            await router.DispatchAsync(expected, context);

            Assert.Equal(expected, received);
        }

        [Fact]
        public async Task DispatchAsync_WithMultipleSubscribers_InvokesAllCallbacks()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            using IDisposable first =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            using IDisposable second =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            using IDisposable third =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal(3, invocationCount);
        }

        [Fact]
        public async Task DispatchAsync_InvokesSubscribersInRegistrationOrder()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            var invocationOrder = new List<int>();

            using IDisposable first =
                router.Subscribe<TestPacket>(_ => invocationOrder.Add(1));

            using IDisposable second =
                router.Subscribe<TestPacket>(_ => invocationOrder.Add(2));

            using IDisposable third =
                router.Subscribe<TestPacket>(_ => invocationOrder.Add(3));

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal([1, 2, 3], invocationOrder);
        }

        [Fact]
        public async Task DispatchAsync_WithDifferentPacketTypes_OnlyInvokesMatchingSubscribers()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int testPacketCount = 0;
            int anotherPacketCount = 0;

            using IDisposable first =
                router.Subscribe<TestPacket>(_ => testPacketCount++);

            using IDisposable second =
                router.Subscribe<AnotherTestPacket>(_ => anotherPacketCount++);

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal(1, testPacketCount);
            Assert.Equal(0, anotherPacketCount);
        }

        [Fact]
        public async Task DispatchAsync_AfterSubscriptionDisposed_DoesNotInvokeCallback()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            IDisposable subscription =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            subscription.Dispose();

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal(0, invocationCount);
        }

        [Fact]
        public async Task DispatchAsync_WithOneDisposedSubscriber_InvokesRemainingSubscribers()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int firstCount = 0;
            int secondCount = 0;

            IDisposable first =
                router.Subscribe<TestPacket>(_ => firstCount++);

            using IDisposable second =
                router.Subscribe<TestPacket>(_ => secondCount++);

            first.Dispose();

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal(0, firstCount);
            Assert.Equal(1, secondCount);
        }

        [Fact]
        public async Task DispatchAsync_WithDisposedSubscriptionTwice_DoesNotThrow()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            IDisposable subscription =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            subscription.Dispose();
            subscription.Dispose();

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.Equal(0, invocationCount);
        }

        [Fact]
        public async Task DispatchAsync_WithAsyncSubscriber_AwaitsCallback()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            bool callbackCompleted = false;

            using IDisposable subscription =
                router.Subscribe<TestPacket>(async (_, _, _) =>
                {
                    await Task.Delay(20);
                    callbackCompleted = true;
                });

            await router.DispatchAsync(new TestPacket("Hello"), context);

            Assert.True(callbackCompleted);
        }

        [Fact]
        public async Task DispatchAsync_WhenSubscriberThrows_InvokesRemainingSubscribers()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            using IDisposable first =
                router.Subscribe<TestPacket>(_ =>
                    throw new InvalidOperationException("Test exception"));

            using IDisposable second =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            await Assert.ThrowsAsync<AggregateException>(
                () => router.DispatchAsync(
                    new TestPacket("Hello"),
                    context));

            Assert.Equal(1, invocationCount);
        }

        [Fact]
        public async Task DispatchAsync_WhenMultipleSubscribersThrow_CollectsAllExceptions()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            using IDisposable first =
                router.Subscribe<TestPacket>(_ =>
                    throw new InvalidOperationException("First"));

            using IDisposable second =
                router.Subscribe<TestPacket>(_ =>
                    throw new ArgumentException("Second"));

            AggregateException exception =
                await Assert.ThrowsAsync<AggregateException>(
                    () => router.DispatchAsync(
                        new TestPacket("Hello"),
                        context));

            Assert.Equal(2, exception.InnerExceptions.Count);
        }

        [Fact]
        public async Task DispatchAsync_WhenCancellationRequested_StopsDispatch()
        {
            using var router = new PacketRouter();
            using var cancellationTokenSource = new CancellationTokenSource();

            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            using IDisposable first =
                router.Subscribe<TestPacket>(_ =>
                {
                    invocationCount++;
                    cancellationTokenSource.Cancel();
                });

            using IDisposable second =
                router.Subscribe<TestPacket>(_ => invocationCount++);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => router.DispatchAsync(
                    new TestPacket("Hello"),
                    context,
                    cancellationTokenSource.Token));

            Assert.Equal(1, invocationCount);
        }

        [Fact]
        public async Task DispatchAsync_AfterRouterDisposed_DoesNotInvokeCallbacks()
        {
            var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int invocationCount = 0;

            router.Subscribe<TestPacket>(_ => invocationCount++);

            router.Dispose();

            await Assert.ThrowsAsync<ObjectDisposedException>(
                () => router.DispatchAsync(
                    new TestPacket("Hello"),
                    context));

            Assert.Equal(0, invocationCount);
        }

        [Fact]
        public void Subscribe_AfterRouterDisposed_ThrowsObjectDisposedException()
        {
            var router = new PacketRouter();

            router.Dispose();

            Assert.Throws<ObjectDisposedException>(
                () => router.Subscribe<TestPacket>(_ => { }));
        }

        [Fact]
        public async Task DispatchAsync_WithTwoRouters_KeepsSubscriptionsIndependent()
        {
            using var firstRouter = new PacketRouter();
            using var secondRouter = new PacketRouter();

            PacketContext context = CreatePacketContext();

            int firstCount = 0;
            int secondCount = 0;

            using IDisposable first =
                firstRouter.Subscribe<TestPacket>(_ => firstCount++);

            using IDisposable second =
                secondRouter.Subscribe<TestPacket>(_ => secondCount++);

            await firstRouter.DispatchAsync(
                new TestPacket("Hello"),
                context);

            Assert.Equal(1, firstCount);
            Assert.Equal(0, secondCount);
        }

        [Fact]
        public async Task DispatchAsync_WhenSubscriberIsAddedDuringDispatch_OnlyReceivesNextPacket()
        {
            using var router = new PacketRouter();
            PacketContext context = CreatePacketContext();

            int lateSubscriberCount = 0;

            IDisposable? lateSubscription = null;

            using IDisposable first = router.Subscribe<TestPacket>(_ =>
            {
                lateSubscription ??= router.Subscribe<TestPacket>(
                    _ => lateSubscriberCount++);
            });

            await router.DispatchAsync(new TestPacket("First"), context);

            Assert.Equal(0, lateSubscriberCount);

            await router.DispatchAsync(new TestPacket("Second"), context);

            Assert.Equal(1, lateSubscriberCount);

            lateSubscription?.Dispose();
        }
    }
}
