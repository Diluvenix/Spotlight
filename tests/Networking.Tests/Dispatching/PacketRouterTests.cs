using Spotlight.Networking.Dispatching;
using Spotlight.Networking.Protocol;
using Spotlight.Networking.Protocol.Packets;

namespace Spotlight.Networking.Tests.Dispatching;

public class PacketRouterTests
{
    private sealed record OtherPacket : IPacket;

    private readonly List<Exception> errors = [];
    private readonly PacketRouter router;
    private readonly TextMessagePacket packet = new("test");

    public PacketRouterTests() => router = new PacketRouter(errors.Add);

    private Task DispatchAsync(CancellationToken cancellationToken = default)
        => router.DispatchAsync(packet, null!, cancellationToken);

    [Fact]
    public async Task Dispatch_CallsAllOverloadsInSubscriptionOrder()
    {
        List<int> calls = [];
        router.Subscribe<TextMessagePacket>(_ => { calls.Add(1); });
        router.Subscribe<TextMessagePacket>(async _ => { await Task.Yield(); calls.Add(2); });
        router.Subscribe<TextMessagePacket>((_, _, _) => { calls.Add(3); return Task.CompletedTask; });

        await DispatchAsync();

        Assert.Equal([1, 2, 3], calls);
    }

    [Fact]
    public async Task Dispatch_PassesPacketAndToken()
    {
        using CancellationTokenSource source = new();
        TextMessagePacket? received = null;
        CancellationToken receivedToken = default;
        router.Subscribe<TextMessagePacket>((value, _, token) =>
        {
            (received, receivedToken) = (value, token);
            return Task.CompletedTask;
        });

        await DispatchAsync(source.Token);

        Assert.Same(packet, received);
        Assert.Equal(source.Token, receivedToken);
    }

    [Fact]
    public async Task Dispatch_IgnoresOtherPacketTypes()
    {
        int calls = 0;
        router.Subscribe<OtherPacket>(_ => { calls++; });

        await DispatchAsync();

        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task Dispose_RemovesOnlyThatSubscription()
    {
        int calls = 0;
        Action<TextMessagePacket> handler = _ => calls++;
        IDisposable first = router.Subscribe(handler);
        router.Subscribe(handler);

        first.Dispose();
        first.Dispose();
        await DispatchAsync();

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task DisposeDuringDispatch_TakesEffectOnNextDispatch()
    {
        int calls = 0;
        IDisposable? second = null;
        router.Subscribe<TextMessagePacket>(_ => { second!.Dispose(); });
        second = router.Subscribe<TextMessagePacket>(_ => { calls++; });

        await DispatchAsync();
        await DispatchAsync();

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Dispatch_ReportsHandlerErrorAndContinues()
    {
        InvalidOperationException expected = new("boom");
        Action<TextMessagePacket> failing = _ => throw expected;
        int calls = 0;
        router.Subscribe(failing);
        router.Subscribe<TextMessagePacket>(_ => { calls++; });

        await DispatchAsync();

        Assert.Same(expected, Assert.Single(errors));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Dispatch_StopsAfterCancellation()
    {
        using CancellationTokenSource source = new();
        int calls = 0;
        router.Subscribe<TextMessagePacket>(_ => { source.Cancel(); });
        router.Subscribe<TextMessagePacket>(_ => { calls++; });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => DispatchAsync(source.Token));

        Assert.Equal(0, calls);
        Assert.Empty(errors);
    }

    [Fact]
    public void Subscribe_RejectsInterfaceType()
        => Assert.Throws<ArgumentException>(() => router.Subscribe<IPacket>(_ => Task.CompletedTask));

    [Fact]
    public void Subscribe_RejectsNullCallbacks()
    {
        Assert.Throws<ArgumentNullException>(
            () => router.Subscribe((Action<TextMessagePacket>)null!));
        Assert.Throws<ArgumentNullException>(
            () => router.Subscribe((Func<TextMessagePacket, Task>)null!));
    }
}
