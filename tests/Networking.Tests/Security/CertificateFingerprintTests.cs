using System.Security.Cryptography;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Helpers;

namespace Spotlight.Networking.Tests.Security;

public class CertificateFingerprintTests
{
    private static readonly string Hex = new string('A', 32) + new string('1', 32);

    [Fact]
    public void Calculate_ReturnsSha256OfCertificate()
        => Assert.Equal(
            Convert.ToHexString(SHA256.HashData(TestEnvironment.Certificate.RawData)),
            CertificateFingerprint.Calculate(TestEnvironment.Certificate));

    [Theory]
    [InlineData(":")]
    [InlineData("-")]
    [InlineData(" ")]
    public void Normalize_RemovesSeparatorsAndUppercases(string separator)
    {
        string formatted = string.Join(separator, Hex.ToLowerInvariant().Chunk(2).Select(pair => new string(pair)));

        Assert.Equal(Hex, CertificateFingerprint.Normalize(formatted));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ABCD")]
    [InlineData("GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")]
    public void Normalize_RejectsInvalidValue(string? value)
        => Assert.ThrowsAny<ArgumentException>(() => CertificateFingerprint.Normalize(value!));
}
