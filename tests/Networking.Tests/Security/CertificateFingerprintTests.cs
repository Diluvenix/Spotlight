using System.Security.Cryptography.X509Certificates;
using Spotlight.Networking.Security;
using Spotlight.Networking.Tests.Security.Helpers;

namespace Spotlight.Networking.Tests.Security;

public class CertificateFingerprintTests
{
    [Fact]
    public void Calculate_Returns64CharacterUppercaseSha256Hex()
    {
        using X509Certificate2 certificate = TestCertificateFactory.CreateValid();

        string fingerprint = CertificateFingerprint.Calculate(certificate);

        Assert.Equal(64, fingerprint.Length);
        Assert.Equal(fingerprint.ToUpperInvariant(), fingerprint);
        Assert.All(fingerprint, character => Assert.True(Uri.IsHexDigit(character)));
    }

    [Fact]
    public void Calculate_ReturnsSameFingerprintForSameCertificate()
    {
        using X509Certificate2 certificate = TestCertificateFactory.CreateValid();

        Assert.Equal(
            CertificateFingerprint.Calculate(certificate),
            CertificateFingerprint.Calculate(certificate)
        );
    }

    [Fact]
    public void Calculate_ThrowsWhenCertificateIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => CertificateFingerprint.Calculate(null!));
    }

    [Fact]
    public void Normalize_RemovesSupportedSeparatorsAndUppercases()
    {
        const string expected = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        string separated = string.Join(':', Enumerable.Range(0, 32)
            .Select(index => expected.Substring(index * 2, 2).ToLowerInvariant()));

        Assert.Equal(expected, CertificateFingerprint.Normalize(separated));
        Assert.Equal(expected, CertificateFingerprint.Normalize(expected.ToLowerInvariant()));
        Assert.Equal(expected, CertificateFingerprint.Normalize(
            string.Join('-', Enumerable.Range(0, 32)
                .Select(index => expected.Substring(index * 2, 2))))
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-fingerprint")]
    [InlineData("012345")]
    [InlineData("GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")]
    public void Normalize_InvalidFingerprint_Throws(string? fingerprint)
    {
        Assert.ThrowsAny<ArgumentException>(
            () => CertificateFingerprint.Normalize(fingerprint!)
        );
    }

    [Fact]
    public void Matches_ReturnsTrueForMatchingFingerprint()
    {
        using X509Certificate2 certificate = TestCertificateFactory.CreateValid();
        string fingerprint = CertificateFingerprint.Calculate(certificate);

        Assert.True(CertificateFingerprint.Matches(certificate, fingerprint));
    }

    [Fact]
    public void Matches_AcceptsNormalizedFingerprint()
    {
        using X509Certificate2 certificate = TestCertificateFactory.CreateValid();
        string fingerprint = CertificateFingerprint.Calculate(certificate);
        string separated = string.Join(':', Enumerable.Range(0, 32)
            .Select(index => fingerprint.Substring(index * 2, 2).ToLowerInvariant())
        );

        Assert.True(CertificateFingerprint.Matches(certificate, separated));
    }

    [Fact]
    public void Matches_ReturnsFalseForDifferentCertificate()
    {
        using X509Certificate2 first = TestCertificateFactory.CreateValid();
        using X509Certificate2 second = TestCertificateFactory.CreateValid();

        Assert.False(CertificateFingerprint.Matches(
            first,
            CertificateFingerprint.Calculate(second))
        );
    }

    [Fact]
    public void Matches_ThrowsWhenCertificateIsNull()
    {
        Assert.Throws<ArgumentNullException>(
            () => CertificateFingerprint.Matches(null!, new string('A', 64))
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("invalid")]
    public void Matches_InvalidExpectedFingerprint_Throws(string? fingerprint)
    {
        using X509Certificate2 certificate = TestCertificateFactory.CreateValid();

        Assert.ThrowsAny<ArgumentException>(
            () => CertificateFingerprint.Matches(certificate, fingerprint!)
        );
    }
}
