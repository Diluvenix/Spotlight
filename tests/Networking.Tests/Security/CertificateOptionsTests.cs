using Spotlight.Networking.Security;
using System.Net;

namespace Spotlight.Networking.Tests.Security
{
    public class CertificateOptionsTests
    {
        [Fact]
        public void Constructor_Valid_NoThrows()
        {
            CertificateOptions _ = new( 
                certificatePath: "path",
                password: "password",
                subjectName: "sn",
                dnsNames: [],
                ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
            );

            Assert.True(true);
        }

        [Theory]
        [InlineData("")]
        public void Constructor_InvalidPath_Throws(string certificatePath)
        {
            Assert.Throws<ArgumentException>(
                () => new CertificateOptions(
                    certificatePath: certificatePath,
                    password: "password",
                    subjectName: "sn",
                    dnsNames: [],
                    ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
                )
            );
        }

        [Theory]
        [InlineData("")]
        public void Constructor_InvalidPassword_Throws(string password)
        {
            Assert.Throws<ArgumentException>(
                () => new CertificateOptions(
                    certificatePath: "path",
                    password: password,
                    subjectName: "sn",
                    dnsNames: [],
                    ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
                )
            );
        }

        [Theory]
        [InlineData("")]
        public void Constructor_InvalidSN_Throws(string sn)
        {
            Assert.Throws<ArgumentException>(
                () => new CertificateOptions(
                    certificatePath: "path",
                    password: "password",
                    subjectName: sn,
                    dnsNames: [],
                    ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
                )
            );
        }

        public static TheoryData<TimeSpan> InvalidValidityPeriods =>
        [
            TimeSpan.Zero,
            TimeSpan.FromMinutes(-5)
        ];
        [Theory]
        [MemberData(nameof(InvalidValidityPeriods))]
        public void Constructor_InvalidValidityPeriod_Throws(TimeSpan validityPeriod)
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => new CertificateOptions(
                    certificatePath: "path",
                    password: "password",
                    subjectName: "sn",
                    validityPeriod: validityPeriod,
                    dnsNames: [],
                    ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]
                )
            );
        }

        public static TheoryData<IReadOnlyList<string>> InvalidDnsNames =>
        [
            [],
            [""],
            ["localhost", ""]
        ];
        [Theory]
        [MemberData(nameof(InvalidDnsNames))]
        public void Constructor_InvalidDnsNames_Throws(IReadOnlyList<string> dnsNames)
        {
            Assert.Throws<ArgumentException>(
                () => new CertificateOptions(
                    certificatePath: "path",
                    password: "password",
                    subjectName: "sn",
                    dnsNames: dnsNames,
                    ipAddresses: []
                )
            );
        }

        public static TheoryData<IReadOnlyList<IPAddress>> InvalidIPAddresses =>
        [
            [],
        ];
        [Theory]
        [MemberData(nameof(InvalidIPAddresses))]
        public void Constructor_InvalidIPAddresses_Throws(IReadOnlyList<IPAddress> ipAddresses)
        {
            Assert.Throws<ArgumentException>(
                () => new CertificateOptions(
                    certificatePath: "path",
                    password: "password",
                    subjectName: "sn",
                    dnsNames: [],
                    ipAddresses: ipAddresses
                )
            );
        }
    }
}
