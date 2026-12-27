using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Security
{
    public sealed class CertificateManager
    {
        private const int RSAKeySize = 3072;
        private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

        public static X509Certificate2 LoadOrCreate(CertificateOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);

            if (File.Exists(options.CertificatePath))
            {
                X509Certificate2 certificate = Load(options.CertificatePath, options.Password);

                try
                {
                    Validate(certificate);
                    return certificate;
                }
                catch
                {
                    certificate.Dispose();
                    throw;
                }
            }

            using X509Certificate2 createdCertificate = Create(options);

            Validate(createdCertificate);
            Save(createdCertificate, options.CertificatePath, options.Password);

            return Load(options.CertificatePath, options.Password);
        }

        private static X509Certificate2 Load(string path, string password)
        {
            byte[] fileData = File.ReadAllBytes(path);

            X509KeyStorageFlags flags = OperatingSystem.IsLinux()
                ? X509KeyStorageFlags.EphemeralKeySet
                : X509KeyStorageFlags.DefaultKeySet;

            return X509CertificateLoader.LoadPkcs12(fileData, password, flags);
        }

        internal static X509Certificate2 Create(CertificateOptions options)
        {
            using RSA rsa = RSA.Create(RSAKeySize);

            CertificateRequest request = new(
                options.SubjectName,
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );

            request.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    certificateAuthority: false,
                    hasPathLengthConstraint: false,
                    pathLengthConstraint: 0,
                    critical: true
                )
            );

            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature,
                    critical: true
                )
            );

            OidCollection enhancedKeyUsage =
            [
                new Oid(ServerAuthenticationOid)
            ];
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(
                    enhancedKeyUsage,
                    critical: false
                )
            );

            SubjectAlternativeNameBuilder sanBuilder = new();
            foreach (string dnsName in options.DnsNames)
                sanBuilder.AddDnsName(dnsName);
            foreach (IPAddress iPAddress in options.IpAddresses)
                sanBuilder.AddIpAddress(iPAddress);

            request.CertificateExtensions.Add(sanBuilder.Build());

            DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
            DateTimeOffset notAfter = notBefore.Add(options.ValidityPeriod);

            return request.CreateSelfSigned(notBefore, notAfter);
        }

        private static void Validate(X509Certificate2 certificate)
        {
            ArgumentNullException.ThrowIfNull(certificate);

            DateTime now = DateTime.UtcNow;

            if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
                throw new InvalidOperationException("The server certificate is not currently valid.");

            if (!certificate.HasPrivateKey)
                throw new InvalidOperationException("The server certificate does not contain a private key.");

            using RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa is null || rsa.KeySize < RSAKeySize)
                throw new InvalidOperationException($"The server certificate must use an RSA key of at least {RSAKeySize} bits.");

            X509BasicConstraintsExtension? basicConstraints =
                certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            if (basicConstraints is null || basicConstraints.CertificateAuthority)
                throw new InvalidOperationException("The server certificate must not be a certificate authority.");

            X509KeyUsageExtension? keyUsage =
                certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (keyUsage is null || !keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
                throw new InvalidOperationException("The server certificate must allow digital signatures.");

            X509EnhancedKeyUsageExtension? enhancedKeyUsage =
                certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            bool supportsServerAuthentication =
                enhancedKeyUsage?.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuthenticationOid) == true;
            if (!supportsServerAuthentication)
                throw new InvalidOperationException("The certificate is not valid for server authentication.");

            if (!certificate.Extensions.OfType<X509Extension>().Any(extension => extension.Oid?.Value == "2.5.29.17"))
                throw new InvalidOperationException("The server certificate does not contain a Subject Alternative Name.");
        }

        internal static void Save(X509Certificate2 certificate, string path, string password)
        {
            string fullPath = Path.GetFullPath(path);
            string? directory = Path.GetDirectoryName(fullPath);

            if (directory is not null)
                Directory.CreateDirectory(directory);

            string temporaryPath = fullPath + "." + Guid.NewGuid() + ".tmp";

            byte[] pfxData = certificate.ExportPkcs12(
                Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);

            FileStreamOptions fileOptions = new()
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None
            };

            if (!OperatingSystem.IsWindows())
                fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            try
            {
                using (FileStream stream = new(temporaryPath, fileOptions))
                {
                    stream.Write(pfxData);
                    stream.Flush(flushToDisk: true);
                }

                File.Move(temporaryPath, fullPath, overwrite: false);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }
    }
}
