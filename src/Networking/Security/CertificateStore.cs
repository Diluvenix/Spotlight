using System.Text.Json;

namespace Spotlight.Networking.Security
{
    public sealed class CertificateStore
    {
        private static readonly JsonSerializerOptions jsonOptions = new()
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true
        };

        private readonly string filePath;
        private readonly SemaphoreSlim semaphore = new(1, 1);

        private Dictionary<string, TrustedCertificate>? certificates;

        public CertificateStore(string filePath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

            this.filePath = Path.GetFullPath(filePath);
        }

        public async Task<TrustedCertificate?> GetAsync(string serverKey, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(serverKey);

            await semaphore.WaitAsync(cancellationToken);

            try
            {
                await EnsureLoadedAsync(cancellationToken);

                return certificates!.GetValueOrDefault(serverKey);
            }
            finally
            {
                semaphore.Release();
            }
        }

        public async Task TrustAsync(string serverKey, string fingerprint, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(serverKey);
            ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);

            string normalizedFingerprint = CertificateFingerprint.Normalize(fingerprint);

            await semaphore.WaitAsync(cancellationToken);

            try
            {
                await EnsureLoadedAsync(cancellationToken);

                DateTime now = DateTime.UtcNow;

                certificates![serverKey] = new TrustedCertificate
                {
                    ServerKey = serverKey,
                    Fingerprint = normalizedFingerprint,
                    TrustedAtUtc = now,
                    LastSeenAtUtc = now
                };

                await SaveAsync(cancellationToken);
            }
            finally
            {
                semaphore.Release();
            }
        }

        public async Task<bool> RemoveAsync(string serverKey, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(serverKey);

            await semaphore.WaitAsync(cancellationToken);

            try
            {
                await EnsureLoadedAsync(cancellationToken);

                if (!certificates!.Remove(serverKey))
                    return false;

                await SaveAsync(cancellationToken);

                return true;
            }
            finally
            {
                semaphore.Release();
            }
        }

        private async Task EnsureLoadedAsync(CancellationToken cancellationToken)
        {
            if (certificates is not null)
                return;

            if (!File.Exists(filePath))
            {
                certificates = new Dictionary<string, TrustedCertificate>(StringComparer.OrdinalIgnoreCase);

                return;
            }

            await using FileStream stream = new(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 4096,
                useAsync: true
            );

            CertificateStoreDocument? document = await JsonSerializer.DeserializeAsync<CertificateStoreDocument>(
                stream,
                jsonOptions,
                cancellationToken
            ) ?? throw new InvalidDataException("The certificate store is empty or invalid.");

            if (document.Version != CertificateStoreDocument.CURRENT_VERSION)
                throw new InvalidDataException($"Unsupported certificate store version: {document.Version}");

            certificates = new Dictionary<string, TrustedCertificate>(StringComparer.OrdinalIgnoreCase);

            foreach (TrustedCertificate certificate in document.Certificates)
            {
                if (string.IsNullOrWhiteSpace(certificate.ServerKey) ||
                    string.IsNullOrWhiteSpace(certificate.Fingerprint))
                    throw new InvalidDataException("The certificate store contains an invalid entry.");

                certificates[certificate.ServerKey] = certificate;
            }
        }

        private async Task SaveAsync(CancellationToken cancellationToken)
        {
            string? directory = Path.GetDirectoryName(filePath);

            if (directory is not null)
                Directory.CreateDirectory(directory);

            CertificateStoreDocument document = new()
            {
                Version = 1,
                Certificates = [.. certificates!.Values]
            };

            string temporaryPath = filePath + ".tmp";

            try
            {
                await using (FileStream stream = new(
                    temporaryPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: 4096,
                    useAsync: true)
                )
                {
                    await JsonSerializer.SerializeAsync(
                        stream,
                        document,
                        jsonOptions,
                        cancellationToken
                    );

                    await stream.FlushAsync(cancellationToken);
                }

                File.Move(temporaryPath, filePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }

        public async Task<bool> MarkSeenAsync(
            string serverKey, string presentedFingerprint,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(serverKey);
            ArgumentException.ThrowIfNullOrWhiteSpace(presentedFingerprint);

            await semaphore.WaitAsync(cancellationToken);

            try
            {
                await EnsureLoadedAsync(cancellationToken);

                if (!certificates!.TryGetValue(serverKey, out TrustedCertificate? trusted))
                    return false;

                if (!string.Equals(trusted.Fingerprint, presentedFingerprint, StringComparison.OrdinalIgnoreCase))
                    return false;

                certificates[serverKey] = trusted with
                {
                    LastSeenAtUtc = DateTime.UtcNow
                };

                await SaveAsync(cancellationToken);

                return true;
            }
            finally
            {
                semaphore.Release();
            }
        }
    }
}