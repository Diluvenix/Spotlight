namespace Spotlight.Networking.Security
{
    public sealed record class TrustedCertificate
    {
        public required string ServerKey { get; init; }
        public required string Fingerprint { get; init; }
        public required DateTime TrustedAtUtc { get; init; }
        public DateTime LastSeenAtUtc { get; init; }
    }
}
