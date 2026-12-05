using System.Security.Cryptography;

namespace CistaNAS.Shared.Crypto.V3;

/// <summary>
/// AuthenticationKey 用のサーバー側 verifier。
/// AuthenticationKey 自体は保存せず、Argon2id の salt と出力だけを保存する。
/// </summary>
public static class V3AuthenticationVerifier
{
    private const string Prefix = "$cistanas-v3-argon2id$";

    public static string Hash(
        ReadOnlySpan<byte> authenticationKey,
        int memoryCostKiB = 65536,
        int timeCost = 4,
        int parallelism = 4)
    {
        V3Constants.ValidateKey(authenticationKey, nameof(authenticationKey));
        Argon2idKdf.ValidateParams(timeCost, memoryCostKiB, parallelism);
        byte[] salt = RandomNumberGenerator.GetBytes(V3Constants.PasswordSaltSize);
        byte[] keyCopy = authenticationKey.ToArray();
        byte[] hash = [];
        try
        {
            hash = Argon2idKdf.Derive(keyCopy, salt,
                timeCost, memoryCostKiB, parallelism, V3Constants.KeySize);
            return $"{Prefix}v={V3Constants.Argon2Version};m={memoryCostKiB};t={timeCost};p={parallelism}$"
                + ToBase64Url(salt) + "$" + ToBase64Url(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static bool Verify(ReadOnlySpan<byte> authenticationKey, string verifier)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(verifier) || !verifier.StartsWith(Prefix, StringComparison.Ordinal))
                return false;
            string[] parts = verifier[Prefix.Length..].Split('$');
            if (parts.Length != 3) return false;
            var parameters = parts[0].Split(';', StringSplitOptions.RemoveEmptyEntries);
            if (parameters.Length != 4) return false;
            int version = ParseParameter(parameters, "v");
            int memory = ParseParameter(parameters, "m");
            int time = ParseParameter(parameters, "t");
            int parallelism = ParseParameter(parameters, "p");
            if (version != V3Constants.Argon2Version
                || !Argon2idKdf.IsWithinVerifyLimits(time, memory, parallelism))
                return false;

            byte[] salt = FromBase64Url(parts[1]);
            byte[] expected = FromBase64Url(parts[2]);
            if (salt.Length != V3Constants.PasswordSaltSize || expected.Length != V3Constants.KeySize)
                return false;
            byte[] keyCopy = authenticationKey.ToArray();
            byte[] actual = [];
            try
            {
                actual = Argon2idKdf.Derive(keyCopy, salt,
                    time, memory, parallelism, expected.Length);
                return CryptographicOperations.FixedTimeEquals(actual, expected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(keyCopy);
                CryptographicOperations.ZeroMemory(salt);
                CryptographicOperations.ZeroMemory(expected);
                CryptographicOperations.ZeroMemory(actual);
            }
        }
        catch (FormatException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static int ParseParameter(string[] parameters, string name)
    {
        foreach (string parameter in parameters)
        {
            int separator = parameter.IndexOf('=');
            if (separator > 0 && parameter[..separator] == name
                && int.TryParse(parameter[(separator + 1)..], out int value))
                return value;
        }
        throw new FormatException("Argon2id verifier parameter is missing.");
    }

    private static string ToBase64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromBase64Url(string text)
    {
        string padded = text.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - padded.Length % 4) % 4);
        return Convert.FromBase64String(padded);
    }
}
