using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Spotlight.Networking.Security
{
    public static class CertificateManager
    {
        private const int RSA_KEY_SIZE = 3072;

        public static X509Certificate2 LoadOrCreate(string path, string password)
        {
            ArgumentNullException.ThrowIfNull(path);
            ArgumentException.ThrowIfNullOrWhiteSpace(password);

            string fullPath = Path.GetFullPath(path);

            if (!File.Exists(fullPath))
                Create(fullPath, password);

            X509KeyStorageFlags flags = OperatingSystem.IsLinux()
                ? X509KeyStorageFlags.EphemeralKeySet
                : X509KeyStorageFlags.DefaultKeySet;
            
            X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(
                fullPath, password, flags
            );

            DateTime now = DateTime.Now;
            if (certificate.HasPrivateKey && now >= certificate.NotBefore && now <= certificate.NotAfter)
                return certificate;

            string expiry = certificate.NotAfter.ToString("u");
            certificate.Dispose();
            throw new InvalidOperationException(
                $"Certificate '{fullPath}' is unusable (valid until {expiry}). Delete it to create a new one."
            );
        }

        private static void Create(string fullPath, string password)
        {
            using RSA rsa = RSA.Create(RSA_KEY_SIZE);

            CertificateRequest request = new(
                "CN=Spotlight Server", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1
            );

            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true)
            );
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false)
            );

            DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
            using X509Certificate2 certificate = request.CreateSelfSigned(notBefore, notBefore.AddYears(2));

            byte[] data = certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);

            FileStreamOptions options = new() { 
                Mode = FileMode.CreateNew, 
                Access = FileAccess.Write, 
                Share = FileShare.None 
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            string temporaryPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";

            try
            {
                using (FileStream stream = new(temporaryPath, options))
                {
                    stream.Write(data);
                    stream.Flush(flushToDisk: true);
                }

                File.Move(temporaryPath, fullPath);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }
    }
}
