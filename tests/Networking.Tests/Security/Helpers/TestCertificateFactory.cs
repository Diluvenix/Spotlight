using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Tests.Security.Helpers;

internal static class TestCertificateFactory
{
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    public static X509Certificate2 CreateValid(
        string dnsName = "localhost",
        IPAddress? ipAddress = null)
    {
        return Create(
            includeSan: true,
            includeServerAuthentication: true,
            notBefore: DateTimeOffset.UtcNow.AddMinutes(-5),
            notAfter: DateTimeOffset.UtcNow.AddDays(30),
            dnsName: dnsName,
            ipAddress: ipAddress ?? IPAddress.Loopback);
    }

    public static X509Certificate2 Create(
        bool includeSan = true,
        bool includeServerAuthentication = true,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        string dnsName = "localhost",
        IPAddress? ipAddress = null,
        bool certificateAuthority = false,
        X509KeyUsageFlags keyUsage = X509KeyUsageFlags.DigitalSignature,
        int keySize = 3072)
    {
        using RSA rsa = RSA.Create(keySize);
        CertificateRequest request = new(
            "CN=Spotlight Test Certificate",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(keyUsage, critical: true));

        if (includeServerAuthentication)
        {
            OidCollection usages = [new Oid(ServerAuthenticationOid)];
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(usages, critical: false));
        }

        if (includeSan)
        {
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName(dnsName);
            if (ipAddress is not null)
                san.AddIpAddress(ipAddress);
            request.CertificateExtensions.Add(san.Build());
        }

        X509Certificate2 generated = request.CreateSelfSigned(
            notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5),
            notAfter ?? DateTimeOffset.UtcNow.AddDays(30));

        return generated;
    }

    public static void WritePfx(X509Certificate2 certificate, string path, string password)
    {
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, password));
    }
}
