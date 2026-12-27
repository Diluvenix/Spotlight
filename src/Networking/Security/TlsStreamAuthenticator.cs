using System.Net.Security;

namespace Spotlight.Networking.Security
{
    internal static class TlsStreamAuthenticator
    {
        internal static async Task<SslStream> AuthenticateAsServerAsync(
            Stream transport,
            SslServerAuthenticationOptions authenticationOptions,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(transport);
            ArgumentNullException.ThrowIfNull(authenticationOptions);

            SslStream sslStream = new(transport, false);

            try
            {
                await sslStream.AuthenticateAsServerAsync(authenticationOptions, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                sslStream.Dispose();
                throw;
            }

            return sslStream;
        }

        internal static async Task<SslStream> AuthenticateAsClientAsync(
            Stream transport,
            SslClientAuthenticationOptions authenticationOptions,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(transport);
            ArgumentNullException.ThrowIfNull(authenticationOptions);

            SslStream sslStream = new(transport, false);
            try
            {
                await sslStream.AuthenticateAsClientAsync(authenticationOptions, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                sslStream.Dispose();
                throw;
            }

            return sslStream;
        }
    }
}
