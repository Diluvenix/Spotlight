namespace Spotlight.Networking.Security;

/// <summary>The server presented a certificate that is not pinned.</summary>
/// <param name="fingerprint">Fingerprint of the presented certificate.</param>
/// <param name="innerException">The failed TLS authentication.</param>
public sealed class UntrustedCertificateException(string fingerprint, Exception innerException)
    : Exception("The server certificate is not trusted.", innerException)
{
    /// <summary>Fingerprint presented by the server, to be confirmed by the user.</summary>
    public string Fingerprint { get; } = fingerprint;
}
