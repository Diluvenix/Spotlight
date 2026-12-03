using System.Net;

namespace Spotlight.Networking.Security
{
    internal sealed class CertificateOptions
    {
        public string CertificatePath { get; init; }
        public string Password { get; init; }
        public string SubjectName { get; init; }

        public IReadOnlyCollection<string> DnsNames { get; init; }
        public IReadOnlyCollection<IPAddress> IpAddresses { get; init; }

        public TimeSpan ValidityPeriod { get; init; }

        public CertificateOptions(
            string certificatePath,
            string password,
            string subjectName,
            IReadOnlyCollection<string> dnsNames,
            IReadOnlyCollection<IPAddress> ipAddresses,
            TimeSpan? validityPeriod = null)
        {
            CertificatePath = certificatePath;
            Password = password;
            SubjectName = subjectName;
            DnsNames = dnsNames;
            IpAddresses = ipAddresses;
            ValidityPeriod = validityPeriod ?? TimeSpan.FromDays(730);

            ArgumentException.ThrowIfNullOrWhiteSpace(CertificatePath);
            ArgumentException.ThrowIfNullOrWhiteSpace(Password);
            ArgumentException.ThrowIfNullOrWhiteSpace(SubjectName);

            if (ValidityPeriod <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(validityPeriod), "Certificate validity must be greater than zero.");

            ArgumentNullException.ThrowIfNull(DnsNames);
            ArgumentNullException.ThrowIfNull(IpAddresses);
            if (DnsNames.Count == 0 && IpAddresses.Count == 0)
                throw new ArgumentException("At least one DNS name or IP address must be configured.");

            foreach (string dnsName in DnsNames)
                ArgumentException.ThrowIfNullOrWhiteSpace(dnsName);

            foreach (IPAddress ipAddress in IpAddresses)
                ArgumentNullException.ThrowIfNull(ipAddress);
        }
    }
}
