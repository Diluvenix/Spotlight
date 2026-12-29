using System.Text.Json;

namespace Spotlight.Networking.Security
{
    public sealed class CertificateStore
    {
        private const int CURRENT_VERSION = 1;

        private readonly string path;
        private readonly Lock gate = new();
        private Dictionary<string, TrustedCertificate>? certificates;
        private Dictionary<string, TrustedCertificate> Certificates
        {
            get
            {
                if (certificates is null) Load();
                return certificates!;
            }
            set => certificates = value;
        }
        private static readonly JsonSerializerOptions jsonOptions = new()
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true
        };

        public CertificateStore(string filePath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
            path = Path.GetFullPath(filePath);
        }

        public TrustedCertificate? Get(string serverKey)
        {
            lock (gate)
                return Certificates!.GetValueOrDefault(serverKey);
        }

        public void Trust(string serverKey, string fingerprint)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(serverKey);

            lock (gate)
            {
                DateTime now = DateTime.UtcNow;
                Certificates[serverKey] = new TrustedCertificate()
                {
                    Fingerprint = CertificateFingerprint.Normalize(fingerprint),
                    ServerKey = serverKey,
                    TrustedAtUtc = now,
                    LastSeenAtUtc = now,
                };
                Save();
            }
        }

        public bool Remove(string serverKey)
        {
            lock (gate)
            {
                if (!Certificates.Remove(serverKey))
                    return false;

                Save();
                return true;
            }
        }

        public bool MarkSeen(string serverKey, string fingerprint)
        {
            lock (gate)
            {
                if (!Certificates.TryGetValue(serverKey, out TrustedCertificate? trustedCertificate))
                    return false;

                if (!string.Equals(
                    CertificateFingerprint.Normalize(trustedCertificate.Fingerprint),
                    CertificateFingerprint.Normalize(fingerprint)
                ))
                    return false;

                Certificates[serverKey] = trustedCertificate with
                {
                    LastSeenAtUtc = DateTime.UtcNow
                };

                Save();
                return true;
            }
        }

        private void Load()
        {
            if (Certificates is not null) return;

            if (!File.Exists(path))
            {
                Certificates = new(StringComparer.OrdinalIgnoreCase);
                return;
            }

            CertificateStoreDocument document = JsonSerializer.Deserialize<CertificateStoreDocument>(
                File.ReadAllBytes(path), jsonOptions
            ) ?? throw new InvalidDataException("The certificate store is invalid.");

            if (document.Version != CURRENT_VERSION)
                throw new InvalidDataException($"Unsupported certificate store version: {document.Version}");

            Certificates = new Dictionary<string, TrustedCertificate>(StringComparer.OrdinalIgnoreCase);
            foreach (TrustedCertificate certificate in document.Certificates)
            {
                if (string.IsNullOrWhiteSpace(certificate.ServerKey) ||
                    string.IsNullOrWhiteSpace(certificate.Fingerprint))
                    throw new InvalidDataException("The certificate store contains an invalid entry.");

                Certificates[certificate.ServerKey] = certificate with
                {
                    Fingerprint = CertificateFingerprint.Normalize(certificate.Fingerprint)
                };
            }
        }

        private void Save()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string temporaryPath = path + ".tmp";

            CertificateStoreDocument document = new()
            {
                Version = CURRENT_VERSION,
                Certificates = [.. Certificates.Values]
            };

            try
            {
                File.WriteAllBytes(
                    temporaryPath,
                    JsonSerializer.SerializeToUtf8Bytes(document, jsonOptions)
                );
                File.Move(temporaryPath, path, overwrite: true);
            }
            catch
            {
                certificates = null;
                throw;
            }
            finally
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }

        private record class CertificateStoreDocument
        {
            public required int Version { get; set; }
            public required TrustedCertificate[] Certificates { get; set; }
        }
    }
}
