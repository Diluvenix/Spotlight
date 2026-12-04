using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Security.Helpers;

namespace Spotlight.Networking.Tests.Security;

public class CertificateManagerTests
{
    private const string Password = "test-certificate-password";

    private static CertificateOptions CreateOptions(
        string path,
        string? password = Password,
        IReadOnlyCollection<string>? dnsNames = null,
        IReadOnlyCollection<IPAddress>? ipAddresses = null,
        TimeSpan? validityPeriod = null)
    {
        return new CertificateOptions(
            certificatePath: path,
            password: password!,
            subjectName: "CN=Spotlight Test Server",
            dnsNames: dnsNames ?? ["localhost"],
            ipAddresses: ipAddresses ?? [IPAddress.Loopback],
            validityPeriod: validityPeriod);
    }

    [Fact]
    public void LoadOrCreate_WhenFileDoesNotExist_CreatesCertificateAndPfx()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using X509Certificate2 certificate = CertificateManager.LoadOrCreate(CreateOptions(path));

        Assert.True(File.Exists(path));
        Assert.True(certificate.HasPrivateKey);
        Assert.True(certificate.NotBefore.ToUniversalTime() <= DateTime.UtcNow);
        Assert.True(certificate.NotAfter.ToUniversalTime() > DateTime.UtcNow);

        using RSA? rsa = certificate.GetRSAPublicKey();
        Assert.NotNull(rsa);
        Assert.True(rsa.KeySize >= 3072);
    }

    [Fact]
    public void LoadOrCreate_CreatesMissingParentDirectories()
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, "nested", "certificates", "server.pfx");

        using X509Certificate2 certificate =
            CertificateManager.LoadOrCreate(CreateOptions(path));

        Assert.True(File.Exists(path));
        Assert.True(certificate.HasPrivateKey);
    }

    [Fact]
    public void LoadOrCreate_CreatedCertificateContainsExpectedExtensions()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using X509Certificate2 certificate =
            CertificateManager.LoadOrCreate(CreateOptions(
                path,
                dnsNames: ["localhost", "spotlight.local"],
                ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
            ));

        X509BasicConstraintsExtension? basicConstraints =
            certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
        Assert.NotNull(basicConstraints);
        Assert.False(basicConstraints.CertificateAuthority);

        X509KeyUsageExtension? keyUsage =
            certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
        Assert.NotNull(keyUsage);
        Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature));

        X509EnhancedKeyUsageExtension? enhancedKeyUsage =
            certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();
        Assert.NotNull(enhancedKeyUsage);
        Assert.Contains(enhancedKeyUsage.EnhancedKeyUsages.Cast<Oid>(),
            oid => oid.Value == "1.3.6.1.5.5.7.3.1");

        X509Extension? sanExtension =
            certificate.Extensions.Cast<X509Extension>()
                .SingleOrDefault(extension => extension.Oid?.Value == "2.5.29.17");
        Assert.NotNull(sanExtension);

        string sanText = sanExtension.Format(multiLine: true);
        Assert.Contains("localhost", sanText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("spotlight.local", sanText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LoadOrCreate_WhenCertificateExists_LoadsExistingCertificate()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using X509Certificate2 first = CertificateManager.LoadOrCreate(CreateOptions(path));
        string originalFingerprint = CertificateFingerprint.Calculate(first);
        DateTime originalNotAfter = first.NotAfter;

        using X509Certificate2 second = CertificateManager.LoadOrCreate(CreateOptions(path));

        Assert.Equal(originalFingerprint, CertificateFingerprint.Calculate(second));
        Assert.Equal(originalNotAfter, second.NotAfter);
        Assert.True(second.HasPrivateKey);
    }

    [Fact]
    public void LoadOrCreate_RestartPreservesFingerprint()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        string firstFingerprint;
        using (X509Certificate2 first = CertificateManager.LoadOrCreate(CreateOptions(path)))
            firstFingerprint = CertificateFingerprint.Calculate(first);

        using X509Certificate2 reloaded =
            CertificateManager.LoadOrCreate(CreateOptions(path));

        Assert.Equal(firstFingerprint, CertificateFingerprint.Calculate(reloaded));
    }

    [Fact]
    public void LoadOrCreate_UsesConfiguredValidityPeriod()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");
        TimeSpan validity = TimeSpan.FromDays(90);

        using X509Certificate2 certificate =
            CertificateManager.LoadOrCreate(CreateOptions(path, validityPeriod: validity));

        TimeSpan actual = certificate.NotAfter - certificate.NotBefore;
        Assert.InRange(actual, validity - TimeSpan.FromSeconds(2), validity + TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void LoadOrCreate_ThrowsWhenOptionsAreNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => CertificateManager.LoadOrCreate(null!)
        );
    }

    [Fact]
    public void LoadOrCreate_ThrowsWhenExistingPfxHasWrongPassword()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 _ = CertificateManager.LoadOrCreate(CreateOptions(path))) { }

        Assert.ThrowsAny<CryptographicException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path, password: "wrong-password"))
        );
    }

    [Fact]
    public void LoadOrCreate_ThrowsWhenExistingPfxIsCorrupt_AndDoesNotReplaceIt()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");
        byte[] corruptData = [1, 2, 3, 4, 5];
        File.WriteAllBytes(path, corruptData);

        Assert.ThrowsAny<CryptographicException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );

        Assert.Equal(corruptData, File.ReadAllBytes(path));
    }

    [Fact]
    public void LoadOrCreate_RejectsExpiredCertificate_AndDoesNotReplaceIt()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 expired = CertificateManager.Create(new CertificateOptions(
                "file", "password",
                "CN=Spotlight Test Server",
                [], [IPAddress.Loopback], TimeSpan.FromSeconds(5)
            )
        ))
        {
            CertificateManager.Save(expired, path, Password);
        }

        byte[] originalData = File.ReadAllBytes(path);

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );

        Assert.Equal(originalData, File.ReadAllBytes(path));
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithoutServerAuthenticationEku()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate = 
            TestCertificateFactory.Create(includeServerAuthentication: false))
        {
            CertificateManager.Save(certificate, path, Password);
        }

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithoutSan()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate =
            TestCertificateFactory.Create(includeSan: false))
        {
            CertificateManager.Save(certificate, path, Password);
        }

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateThatIsCa()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate =
            TestCertificateFactory.Create(certificateAuthority: true))
        {
            CertificateManager.Save(certificate, path, Password);
        }

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithoutDigitalSignatureUsage()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate =
            TestCertificateFactory.Create(keyUsage: X509KeyUsageFlags.KeyEncipherment))
        {
            CertificateManager.Save(certificate, path, Password);
        }

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithInsufficientRsaKeySize()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate =
            TestCertificateFactory.Create(keySize: 2048))
        {
            CertificateManager.Save(certificate, path, Password);
        }

        Assert.Throws<InvalidOperationException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }

    [Fact]
    public void LoadOrCreate_RejectsCertificateWithoutPrivateKey()
    {
        using TemporaryDirectory directory = new();
        string path = directory.GetFilePath("server.pfx");

        using (X509Certificate2 certificate = CertificateManager.Create(new CertificateOptions(
                "file", "password",
                "SN=Spotlight Test Certificate",
                [], [IPAddress.Loopback], TimeSpan.FromMinutes(5)
            )
        ))
        {
            File.WriteAllBytes(path, certificate.Export(X509ContentType.Cert));
        }

        Assert.ThrowsAny<CryptographicException>(
            () => CertificateManager.LoadOrCreate(CreateOptions(path))
        );
    }
}
