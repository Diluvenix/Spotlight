using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Security;

public static class CertificateFingerprint
{
    public static string Calculate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        return certificate.GetCertHashString(HashAlgorithmName.SHA256);
    }

    public static string Normalize(string fingerprint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);

        string normalized = fingerprint.Replace(":", "").Replace("-", "").Replace(" ", "").ToUpperInvariant();

        if (normalized.Length != 64 || !normalized.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Invalid SHA-256 certificate fingerprint.", nameof(fingerprint));

        return normalized;
    }
}
