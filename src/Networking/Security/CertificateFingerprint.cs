using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Security
{
    internal static class CertificateFingerprint
    {
        public static string Calculate(X509Certificate2 certificate)
        {
            ArgumentNullException.ThrowIfNull(certificate);

            byte[] hash = SHA256.HashData(certificate.RawData);

            return Convert.ToHexString(hash);
        }

        public static string Normalize(string fingerprint)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);

            string normalized = fingerprint
                .Replace(":", "")
                .Replace("-", "")
                .Replace(" ", "")
                .ToUpperInvariant();

            if (normalized.Length != 64 || !normalized.All(Uri.IsHexDigit))
                throw new ArgumentException("Invalid SHA-256 certificate fingerprint.");

            return normalized;
        }

        public static bool Matches(X509Certificate2 certificate, string expectedFingerprint)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            ArgumentException.ThrowIfNullOrWhiteSpace(expectedFingerprint);

            byte[] actual = Convert.FromHexString(Calculate(certificate));
            byte[] expected = Convert.FromHexString(Normalize(expectedFingerprint));

            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
    }
}
