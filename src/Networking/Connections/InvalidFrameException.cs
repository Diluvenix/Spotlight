namespace Spotlight.Networking.Connections
{
    public sealed class InvalidFrameException : Exception
    {
        public InvalidFrameException(string message) : base(message)
        {
        }
    }
}
