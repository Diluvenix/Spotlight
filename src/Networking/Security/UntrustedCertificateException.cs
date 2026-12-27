namespace Spotlight.Networking.Security
{
    public sealed class UntrustedCertificateException(string fingerprint, Exception innerException)
        : Exception("The server certificate is not trusted.", innerException)
    {
        public string Fingerprint { get; } = fingerprint;
    }
}
