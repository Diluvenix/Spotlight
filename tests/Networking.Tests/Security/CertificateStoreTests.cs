using Spotlight.Networking.Security;

namespace Spotlight.Networking.Tests.Security.Certificates
{
    public sealed class CertificateStoreTests : IDisposable
    {
        private readonly string directory;
        private readonly string filePath;

        private const string ServerKey = "games.example.com:5000";
        private const string FingerprintA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        private const string FingerprintB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

        public CertificateStoreTests()
        {
            directory = Path.Combine(Path.GetTempPath(), "Spotlight.Tests", Guid.NewGuid().ToString("N"));

            filePath = Path.Combine(directory, "trusted-certificates.json");
        }

        [Fact]
        public async Task GetAsync_ReturnsNullForUnknownServer()
        {
            CertificateStore store = CreateStore();

            TrustedCertificate? result = await store.GetAsync(ServerKey);

            Assert.Null(result);
        }

        [Fact]
        public async Task TrustAsync_AddsCertificate()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            TrustedCertificate? result = await store.GetAsync(ServerKey);

            Assert.NotNull(result);
            Assert.Equal(ServerKey, result.ServerKey);
            Assert.Equal(FingerprintA, result.Fingerprint);
        }

        [Fact]
        public async Task TrustAsync_SetsTimestamps()
        {
            CertificateStore store = CreateStore();

            DateTime before = DateTime.UtcNow;

            await store.TrustAsync(ServerKey, FingerprintA);

            DateTime after = DateTime.UtcNow;

            TrustedCertificate? result = await store.GetAsync(ServerKey);

            Assert.NotNull(result);
            Assert.InRange(result.TrustedAtUtc, before, after);
            Assert.InRange(result.LastSeenAtUtc, before, after);
        }

        [Fact]
        public async Task TrustAsync_NormalizesFingerprint()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA.ToLowerInvariant());

            TrustedCertificate? result = await store.GetAsync(ServerKey);

            Assert.NotNull(result);
            Assert.Equal(FingerprintA, result.Fingerprint);
        }

        [Fact]
        public async Task TrustAsync_RejectsInvalidFingerprint()
        {
            CertificateStore store = CreateStore();

            await Assert.ThrowsAsync<ArgumentException>(() => store.TrustAsync(ServerKey, "invalid"));
        }

        [Fact]
        public async Task TrustAsync_RejectsFingerprintWithWrongLength()
        {
            CertificateStore store = CreateStore();

            await Assert.ThrowsAsync<ArgumentException>(
                () => store.TrustAsync(ServerKey, "AABB"));
        }

        [Fact]
        public async Task TrustAsync_UpdatesExistingCertificate()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);
            await store.TrustAsync(ServerKey, FingerprintB);

            TrustedCertificate? result = await store.GetAsync(ServerKey);

            Assert.NotNull(result);
            Assert.Equal(FingerprintB, result.Fingerprint);
        }

        [Fact]
        public async Task TrustAsync_PersistsCertificateToDisk()
        {
            CertificateStore firstStore = CreateStore();

            await firstStore.TrustAsync(ServerKey, FingerprintA);

            CertificateStore secondStore = CreateStore();

            TrustedCertificate? result = await secondStore.GetAsync(ServerKey);

            Assert.NotNull(result);
            Assert.Equal(FingerprintA, result.Fingerprint);
        }

        [Fact]
        public async Task RemoveAsync_RemovesExistingCertificate()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            bool removed = await store.RemoveAsync(ServerKey);

            Assert.True(removed);
            Assert.Null(await store.GetAsync(ServerKey));
        }

        [Fact]
        public async Task RemoveAsync_ReturnsFalseForUnknownServer()
        {
            CertificateStore store = CreateStore();

            bool removed = await store.RemoveAsync(ServerKey);

            Assert.False(removed);
        }

        [Fact]
        public async Task RemoveAsync_PersistsRemovalToDisk()
        {
            CertificateStore firstStore = CreateStore();

            await firstStore.TrustAsync(ServerKey, FingerprintA);
            await firstStore.RemoveAsync(ServerKey);

            CertificateStore secondStore = CreateStore();

            TrustedCertificate? result = await secondStore.GetAsync(ServerKey);

            Assert.Null(result);
        }

        [Fact]
        public async Task MarkSeenAsync_UpdatesLastSeenTimestamp()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            TrustedCertificate? before = await store.GetAsync(ServerKey);

            Assert.NotNull(before);

            await Task.Delay(20);

            bool updated = await store.MarkSeenAsync(
                ServerKey,
                FingerprintA);

            TrustedCertificate? after = await store.GetAsync(ServerKey);

            Assert.True(updated);
            Assert.NotNull(after);

            Assert.Equal(before.TrustedAtUtc, after.TrustedAtUtc);
            Assert.True(after.LastSeenAtUtc > before.LastSeenAtUtc);
        }

        [Fact]
        public async Task MarkSeenAsync_ReturnsFalseForUnknownServer()
        {
            CertificateStore store = CreateStore();

            bool result = await store.MarkSeenAsync(
                ServerKey,
                FingerprintA);

            Assert.False(result);
        }

        [Fact]
        public async Task MarkSeenAsync_ReturnsFalseForDifferentFingerprint()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            TrustedCertificate? before = await store.GetAsync(ServerKey);

            bool result = await store.MarkSeenAsync(
                ServerKey,
                FingerprintB);

            TrustedCertificate? after = await store.GetAsync(ServerKey);

            Assert.False(result);
            Assert.NotNull(before);
            Assert.NotNull(after);

            Assert.Equal(before.LastSeenAtUtc, after.LastSeenAtUtc);
            Assert.Equal(FingerprintA, after.Fingerprint);
        }

        [Fact]
        public async Task Store_CreatesDirectoryIfItDoesNotExist()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            Assert.True(File.Exists(filePath));
        }

        [Fact]
        public async Task Store_CreatesValidJsonFile()
        {
            CertificateStore store = CreateStore();

            await store.TrustAsync(ServerKey, FingerprintA);

            string json = await File.ReadAllTextAsync(filePath);

            Assert.Contains("\"Version\": 1", json);
            Assert.Contains(ServerKey, json);
            Assert.Contains(FingerprintA, json);
        }

        [Fact]
        public async Task Store_RejectsInvalidJson()
        {
            Directory.CreateDirectory(directory);

            await File.WriteAllTextAsync(filePath, "{ invalid json }");

            CertificateStore store = CreateStore();

            await Assert.ThrowsAnyAsync<Exception>(
                () => store.GetAsync(ServerKey));
        }

        [Fact]
        public async Task Store_RejectsUnsupportedVersion()
        {
            Directory.CreateDirectory(directory);

            await File.WriteAllTextAsync(
                filePath,
                """
            {
                "Version": 999,
                "Certificates": []
            }
            """);

            CertificateStore store = CreateStore();

            await Assert.ThrowsAsync<InvalidDataException>(
                () => store.GetAsync(ServerKey));
        }

        [Fact]
        public async Task Store_SupportsConcurrentOperations()
        {
            CertificateStore store = CreateStore();

            Task[] operations = Enumerable.Range(0, 10)
                .Select(i => store.TrustAsync(
                    $"server-{i}:5000",
                    FingerprintA))
                .ToArray();

            await Task.WhenAll(operations);

            for (int i = 0; i < 10; i++)
            {
                TrustedCertificate? result = await store.GetAsync(
                    $"server-{i}:5000");

                Assert.NotNull(result);
            }
        }

        private CertificateStore CreateStore()
        {
            return new CertificateStore(filePath);
        }

        public void Dispose()
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }
}