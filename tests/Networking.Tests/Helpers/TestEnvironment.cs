using Spotlight.Networking.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Tests.Helpers;

internal static class TestEnvironment
{
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    internal static readonly X509Certificate2 Certificate = CreateCertificate();
    internal static string Fingerprint = CertificateFingerprint.Calculate(Certificate);

    internal static X509Certificate2 CreateCertificate(
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        using X509Certificate2 original = CreateEphemeralCertificate(notBefore, notAfter);

        return X509CertificateLoader.LoadPkcs12(
            original.Export(X509ContentType.Pkcs12, "test"), "test", X509KeyStorageFlags.Exportable
        );
    }

    private static X509Certificate2 CreateEphemeralCertificate(
        DateTimeOffset? notBefore, DateTimeOffset? notAfter)
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=Spotlight Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1
        );

        return request.CreateSelfSigned(
            notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5),
            notAfter ?? DateTimeOffset.UtcNow.AddDays(1)
        );
    }
}

internal sealed class TemporaryDirectory : IDisposable
{
    public string Path { get; } =
        System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"spotlight-tests-{Guid.NewGuid():N}");

    public TemporaryDirectory() => Directory.CreateDirectory(Path);

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => Directory.Delete(Path, recursive: true);
}
