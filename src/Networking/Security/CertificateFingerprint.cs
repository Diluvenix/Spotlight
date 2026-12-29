using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Security;

/// <summary>Creates and normalizes SHA-256 certificate fingerprints.</summary>
public static class CertificateFingerprint
{
    /// <summary>Calculates the SHA-256 fingerprint of a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>64 uppercase hexadecimal characters.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> is <see langword="null"/>.</exception>
    public static string Calculate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        return certificate.GetCertHashString(HashAlgorithmName.SHA256);
    }

    /// <summary>Converts a fingerprint into the form returned by <see cref="Calculate"/>.</summary>
    /// <param name="fingerprint">Hexadecimal text; colons, hyphens and spaces are allowed.</param>
    /// <returns>64 uppercase hexadecimal characters.</returns>
    /// <exception cref="ArgumentException">The value is not a SHA-256 fingerprint.</exception>
    public static string Normalize(string fingerprint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);

        string normalized = fingerprint.Replace(":", "").Replace("-", "").Replace(" ", "").ToUpperInvariant();

        if (normalized.Length != 64 || !normalized.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Invalid SHA-256 certificate fingerprint.", nameof(fingerprint));

        return normalized;
    }
}
