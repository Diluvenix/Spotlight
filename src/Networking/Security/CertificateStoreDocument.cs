namespace Spotlight.Networking.Security
{
    internal sealed class CertificateStoreDocument
    {
        public const int CURRENT_VERSION = 1;

        public int Version { get; set; } = CURRENT_VERSION;

        public List<TrustedCertificate> Certificates { get; set; } = [];
    }
}
