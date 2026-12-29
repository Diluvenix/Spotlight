namespace Spotlight.Networking.Security;

/// <summary>An entry of the <see cref="CertificateStore"/>.</summary>
public sealed record class TrustedCertificate
{
    /// <summary>Key of the server.</summary>
    public required string ServerKey { get; init; }
    /// <summary>Trusted SHA-256 fingerprint.</summary>
    public required string Fingerprint { get; init; }
    /// <summary>When the fingerprint was trusted (UTC).</summary>
    public required DateTime TrustedAtUtc { get; init; }
    /// <summary>When the server was last marked as seen (UTC).</summary>
    public required DateTime LastSeenAtUtc { get; init; }
}
