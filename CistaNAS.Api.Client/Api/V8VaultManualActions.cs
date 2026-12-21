using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Client.Api;

/// <summary>Explicit native UI actions. Inputs are never persisted; results contain no passwords.</summary>
public static class V8VaultManualActions
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static async Task<V8VaultEnvelopeWrite> SaveAsync(CistaNasV8SigningIdentityClient client,
        V8VaultConsentSnapshot scope, string passphrase, string confirmation, int kindIndex,
        string target, string value, bool replace, CancellationToken ct)
    {
        if (!string.Equals(passphrase, confirmation, StringComparison.Ordinal))
            throw new ArgumentException("Vault passphrase confirmation does not match.");
        var kind = kindIndex switch
        {
            0 => V8VaultSecretKind.Communication,
            1 => V8VaultSecretKind.Slot,
            2 => V8VaultSecretKind.Volume,
            _ => throw new ArgumentException("Select a supported vault entry type."),
        };
        Guid id = Guid.Empty;
        if (kind == V8VaultSecretKind.Communication
            ? !string.IsNullOrWhiteSpace(target)
            : !Guid.TryParseExact(target.Trim(), "D", out id) || id == Guid.Empty)
            throw new ArgumentException("Invalid vault entry target.");

        byte[] password = EncodeBounded(passphrase);
        byte[]? secret = null;
        try
        {
            secret = EncodeBounded(value);
            return await client.SaveVaultEntryAsync(scope, password, new(kind, id, secret), replace, ct)
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
        }
    }

    public static async Task<IReadOnlyList<V8VaultEntryReference>?> InspectAsync(CistaNasV8SigningIdentityClient client,
        V8VaultConsentSnapshot scope, string passphrase, CancellationToken ct)
    {
        byte[] password = EncodeBounded(passphrase);
        try
        {
            using var opened = await client.UnlockLocalVaultAsync(scope, password, ct).ConfigureAwait(false);
            return opened?.ListEntries();
        }
        finally { CryptographicOperations.ZeroMemory(password); }
    }

    public static string Describe(V8VaultEntryReference entry) => entry.Kind switch
    {
        V8VaultSecretKind.Communication => "コミュニケーション用",
        V8VaultSecretKind.Slot => $"スロット {entry.TargetId:D}",
        V8VaultSecretKind.Volume => $"ボリューム {entry.TargetId:D}",
        _ => throw new ArgumentException("Invalid vault entry type."),
    };

    private static byte[] EncodeBounded(string value)
    {
        if (value.Length is < 1 or > 1024 || Utf8.GetByteCount(value) is < 1 or > 1024)
            throw new ArgumentException("A password must be 1 to 1024 UTF-8 bytes.");
        return Utf8.GetBytes(value);
    }
}
