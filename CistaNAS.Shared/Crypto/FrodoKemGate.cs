namespace CistaNAS.Shared.Crypto;

/// <summary>
/// Bouncy Castle shares a mutable SHAKE engine through the static Frodo parameters.
/// All users of frodokem1344shake must serialize the engine calls, including keygen.
/// </summary>
internal static class FrodoKemGate
{
    internal static readonly object Sync = new();
}
