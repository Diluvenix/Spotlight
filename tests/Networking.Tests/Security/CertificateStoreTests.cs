using System.Text.Json;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Security;

public sealed class CertificateStoreTests : IDisposable
{
    private const string Key = "server:5000";
    private static readonly string First = new('A', 64);
    private static readonly string Second = new('B', 64);

    private readonly TemporaryDirectory directory = new();

    private string StorePath => directory.File("trusted.json");
    private CertificateStore CreateStore() => new(StorePath);

    public void Dispose() => directory.Dispose();

    [Fact]
    public void Get_UnknownServer_ReturnsNullWithoutCreatingFile()
    {
        Assert.Null(CreateStore().Get(Key));
        Assert.False(File.Exists(StorePath));
    }

    [Fact]
    public void Trust_PersistsNormalizedFingerprint()
    {
        CreateStore().Trust(Key, First.ToLowerInvariant());

        TrustedCertificate? entry = CreateStore().Get(Key);

        Assert.NotNull(entry);
        Assert.Equal(First, entry.Fingerprint);
        Assert.Equal(Key, entry.ServerKey);
        Assert.Equal(entry.TrustedAtUtc, entry.LastSeenAtUtc);
    }

    [Fact]
    public void Get_IgnoresCaseOfServerKey()
    {
        CreateStore().Trust("Example.org:5000", First);

        Assert.NotNull(CreateStore().Get("example.ORG:5000"));
    }

    [Fact]
    public void Trust_ReplacesExistingFingerprint()
    {
        CertificateStore store = CreateStore();
        store.Trust(Key, First);
        store.Trust(Key, Second);

        Assert.Equal(Second, CreateStore().Get(Key)!.Fingerprint);
    }

    [Fact]
    public void Remove_DeletesEntryPersistently()
    {
        CertificateStore store = CreateStore();
        store.Trust(Key, First);

        Assert.True(store.Remove(Key));
        Assert.False(store.Remove(Key));
        Assert.Null(CreateStore().Get(Key));
    }

    [Fact]
    public void MarkSeen_UpdatesOnlyLastSeen()
    {
        CertificateStore store = CreateStore();
        store.Trust(Key, First);
        TrustedCertificate before = store.Get(Key)!;
        Thread.Sleep(20);

        Assert.True(store.MarkSeen(Key, First));

        TrustedCertificate after = CreateStore().Get(Key)!;
        Assert.Equal(before.TrustedAtUtc, after.TrustedAtUtc);
        Assert.True(after.LastSeenAtUtc > before.LastSeenAtUtc);
    }

    [Fact]
    public void MarkSeen_ReturnsFalseForUnknownServerOrOtherFingerprint()
    {
        CertificateStore store = CreateStore();
        store.Trust(Key, First);

        Assert.False(store.MarkSeen(Key, Second));
        Assert.False(store.MarkSeen("unknown:1", First));
    }

    [Fact]
    public void Trust_InvalidFingerprint_ChangesNothing()
    {
        Assert.Throws<ArgumentException>(() => CreateStore().Trust(Key, "invalid"));
        Assert.False(File.Exists(StorePath));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"Certificates\":[]}")]
    [InlineData("{\"Version\":1,\"Certificates\":null}")]
    public void Get_RejectsMalformedFile(string content)
    {
        File.WriteAllText(StorePath, content);

        Assert.Throws<JsonException>(() => CreateStore().Get(Key));
    }

    [Fact]
    public void Get_RejectsUnsupportedVersion()
    {
        File.WriteAllText(StorePath, "{\"Version\":0,\"Certificates\":[]}");

        Assert.Throws<InvalidDataException>(() => CreateStore().Get(Key));
    }

    [Fact]
    public void FailedLoad_DoesNotKeepPartialDataOrOverwriteFile()
    {
        CreateStore().Trust(Key, First);
        string valid = File.ReadAllText(StorePath);
        int end = valid.LastIndexOf(']');
        string broken = valid[..end]
            + ",{\"ServerKey\":\"\",\"Fingerprint\":\"x\",\"TrustedAtUtc\":\"2026-01-01T00:00:00Z\","
            + "\"LastSeenAtUtc\":\"2026-01-01T00:00:00Z\"}" + valid[end..];
        File.WriteAllText(StorePath, broken);
        CertificateStore store = CreateStore();

        Assert.Throws<InvalidDataException>(() => store.Get(Key));
        Assert.Throws<InvalidDataException>(() => store.Trust("other:1", Second));
        Assert.Equal(broken, File.ReadAllText(StorePath));
    }

    [Fact]
    public void FailedSave_DiscardsUnsavedChanges()
    {
        CertificateStore store = CreateStore();
        store.Trust(Key, First);
        Directory.CreateDirectory(StorePath + ".tmp");

        Assert.ThrowsAny<Exception>(() => store.Trust(Key, Second));

        Assert.Equal(First, store.Get(Key)!.Fingerprint);
    }

    [Fact]
    public void Trust_FromManyThreads_KeepsAllEntries()
    {
        CertificateStore store = CreateStore();

        Parallel.For(0, 25, index => store.Trust($"server:{index}", First));

        CertificateStore reloaded = CreateStore();
        Assert.All(Enumerable.Range(0, 25), index => Assert.NotNull(reloaded.Get($"server:{index}")));
    }
}
