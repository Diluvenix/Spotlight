using System.Text.Json;

namespace Spotlight.Networking.Security
{
    /// <summary>Stores the trusted certificate fingerprint of each server in a JSON file.</summary>
    /// <remarks>
    /// <para>
    /// Server keys are chosen by the caller, for example "host:port", and are case-insensitive.
    /// </para>
    /// <para>
    /// One instance is thread-safe. Do not use several instances or processes on the same file.
    /// File access is synchronous.
    /// </para>
    /// <para>
    /// All methods can throw <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/>
    /// on file errors, and <see cref="JsonException"/> or <see cref="InvalidDataException"/> if the
    /// file is damaged.
    /// </para>
    /// </remarks>
    public sealed class CertificateStore
    {
        private const int CURRENT_VERSION = 1;

        private static readonly JsonSerializerOptions jsonOptions = new()
        {
            WriteIndented = true,
            RespectNullableAnnotations = true,
            PropertyNameCaseInsensitive = true
        };

        private readonly string path;
        private readonly Lock gate = new();
        private Dictionary<string, TrustedCertificate>? certificates;

        /// <summary>Creates a store. The file is read on first use and created on first change.</summary>
        /// <param name="filePath">Path of the JSON file.</param>
        /// <exception cref="ArgumentException"><paramref name="filePath"/> is null or empty.</exception>
        public CertificateStore(string filePath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
            path = Path.GetFullPath(filePath);
        }

        private Dictionary<string, TrustedCertificate> Certificates
        {
            get
            {
                if (certificates is null) Load();
                return certificates!;
            }
            set => certificates = value;
        }

        /// <summary>Gets the trusted certificate of a server.</summary>
        /// <param name="serverKey">Key of the server.</param>
        /// <returns>The entry, or <see langword="null"/> if the server is unknown.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="serverKey"/> is <see langword="null"/>.</exception>
        public TrustedCertificate? Get(string serverKey)
        {
            lock (gate)
                return Certificates!.GetValueOrDefault(serverKey);
        }

        /// <summary>Updates the last-seen time after a successful connection.</summary>
        /// <param name="serverKey">Key of the server.</param>
        /// <param name="fingerprint">Fingerprint the server presented.</param>
        /// <returns>
        /// <see langword="false"/> if the server is unknown or the fingerprint does not match.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="serverKey"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException"><paramref name="fingerprint"/> is invalid for a known server.</exception>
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

        /// <summary>Removes the trust for a server.</summary>
        /// <param name="serverKey">Key of the server.</param>
        /// <returns><see langword="false"/> if the server was unknown.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="serverKey"/> is <see langword="null"/>.</exception>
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

        /// <summary>Trusts a fingerprint for a server, replacing any existing entry.</summary>
        /// <remarks>Only call this after the user has confirmed the fingerprint.</remarks>
        /// <param name="serverKey">Key of the server.</param>
        /// <param name="fingerprint">SHA-256 fingerprint, with or without separators.</param>
        /// <exception cref="ArgumentException">An argument is empty or the fingerprint is invalid.</exception>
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

        private void Load()
        {
            if (certificates is not null) return;

            if (!File.Exists(path))
            {
                certificates = new(StringComparer.OrdinalIgnoreCase);
                return;
            }

            try
            {
                CertificateStoreDocument document = JsonSerializer.Deserialize<CertificateStoreDocument>(
                    File.ReadAllBytes(path), jsonOptions
                ) ?? throw new InvalidDataException("The certificate store is invalid.");

                if (document.Version != CURRENT_VERSION)
                    throw new InvalidDataException($"Unsupported certificate store version: {document.Version}");

                certificates = new Dictionary<string, TrustedCertificate>(StringComparer.OrdinalIgnoreCase);
                foreach (TrustedCertificate certificate in document.Certificates)
                {
                    if (string.IsNullOrWhiteSpace(certificate.ServerKey) ||
                        string.IsNullOrWhiteSpace(certificate.Fingerprint))
                        throw new InvalidDataException("The certificate store contains an invalid entry.");

                    certificates[certificate.ServerKey] = certificate with
                    {
                        Fingerprint = CertificateFingerprint.Normalize(certificate.Fingerprint)
                    };
                }
            }
            catch
            {
                certificates = null;
                throw;
            }
        }

        private void Save()
        {
            string temporaryPath = path + ".tmp";

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);

                CertificateStoreDocument document = new()
                {
                    Version = CURRENT_VERSION,
                    Certificates = [.. Certificates.Values]
                };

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
