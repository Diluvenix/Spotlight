namespace Spotlight.Networking.Tests.Security.Helpers;

internal sealed class TemporaryDirectory : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(
        System.IO.Path.GetTempPath(),
        "Spotlight.Tests",
        Guid.NewGuid().ToString("N")
    );

    public TemporaryDirectory()
    {
        Directory.CreateDirectory(Path);
    }

    public string GetFilePath(string fileName) =>
        System.IO.Path.Combine(Path, fileName);

    public void Dispose()
    {
        if (Directory.Exists(Path))
            Directory.Delete(Path, recursive: true);
    }
}
