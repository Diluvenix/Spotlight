using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Security;

public sealed class CertificateManagerTests : IDisposable
{
    private const string PASSWORD = "test-password";
    private readonly TemporaryDirectory directory = new();

    private string CertificatePath => directory.File("server.pfx");

    public void Dispose() => directory.Dispose();

    [Fact]
    public void LoadOrCreate_CreatesUsableServerCertificate()
    {
        using X509Certificate2 certificate = CertificateManager.LoadOrCreate(CertificatePath, PASSWORD);
        using RSA? key = certificate.GetRSAPublicKey();

        Assert.True(certificate.HasPrivateKey);
        Assert.Equal(3072, key!.KeySize);
        Assert.InRange(certificate.NotAfter, DateTime.Now.AddDays(720), DateTime.Now.AddDays(735));
        Assert.Equal(
            X509KeyUsageFlags.DigitalSignature,
            Assert.Single(certificate.Extensions.OfType<X509KeyUsageExtension>()).KeyUsages);
        Assert.Contains(
            Assert.Single(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>())
                .EnhancedKeyUsages.Cast<Oid>(),
            oid => oid.Value == "1.3.6.1.5.5.7.3.1");
    }

    [Fact]
    public void LoadOrCreate_LoadsExistingCertificate()
    {
        using X509Certificate2 first = CertificateManager.LoadOrCreate(CertificatePath, PASSWORD);
        using X509Certificate2 second = CertificateManager.LoadOrCreate(CertificatePath, PASSWORD);

        Assert.Equal(first.Thumbprint, second.Thumbprint);
    }

    [Fact]
    public void LoadOrCreate_CreatesDirectoriesAndLeavesNoTemporaryFile()
    {
        string path = Path.Combine(directory.Path, "nested", "certificates", "server.pfx");

        using X509Certificate2 certificate = CertificateManager.LoadOrCreate(path, PASSWORD);

        Assert.Equal(path, Assert.Single(Directory.GetFiles(Path.GetDirectoryName(path)!)));
    }

    [Fact]
    public void LoadOrCreate_RestrictsFileToOwnerOnUnix()
    {
        if (OperatingSystem.IsWindows())
            return;

        using X509Certificate2 certificate = CertificateManager.LoadOrCreate(CertificatePath, PASSWORD);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(CertificatePath));
    }

    [Fact]
    public void LoadOrCreate_RejectsWrongPassword()
    {
        CertificateManager.LoadOrCreate(CertificatePath, PASSWORD).Dispose();

        Assert.ThrowsAny<CryptographicException>(
            () => CertificateManager.LoadOrCreate(CertificatePath, "wrong"));
    }

    [Fact]
    public void LoadOrCreate_RejectsExpiredCertificate()
    {
        using X509Certificate2 expired = TestEnvironment.CreateCertificate(
            DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));
        File.WriteAllBytes(CertificatePath, expired.Export(X509ContentType.Pkcs12, PASSWORD));

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CertificatePath, PASSWORD));
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithoutPrivateKey()
    {
        using X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(
            TestEnvironment.Certificate.RawData);
        File.WriteAllBytes(CertificatePath, publicOnly.Export(X509ContentType.Pkcs12, PASSWORD)!);

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CertificatePath, PASSWORD));
    }

    [Theory]
    [InlineData(null, PASSWORD)]
    [InlineData("server.pfx", null)]
    [InlineData("server.pfx", "")]
    [InlineData("server.pfx", "  ")]
    public void LoadOrCreate_RejectsMissingArguments(string? path, string? password)
        => Assert.ThrowsAny<ArgumentException>(() => CertificateManager.LoadOrCreate(path!, password!));
}
