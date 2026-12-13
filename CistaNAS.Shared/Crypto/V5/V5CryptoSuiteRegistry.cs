namespace CistaNAS.Shared.Crypto.V5;

public sealed class V5CryptoSuiteDisabledException(string message) : InvalidOperationException(message);
