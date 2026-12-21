using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto;
using CistaNAS.Shared.Crypto.V7;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CistaNAS.Client.Api;

public enum V8VaultSecretKind : byte { Communication = 1, Slot = 2, Volume = 3 }
public sealed record V8VaultEntryReference(V8VaultSecretKind Kind, Guid TargetId);

/// <summary>Caller owns and must clear SecretUtf8. No login-credential record type exists.</summary>
public sealed record V8VaultSecret(V8VaultSecretKind Kind, Guid TargetId, ReadOnlyMemory<byte> SecretUtf8);

/// <summary>Explicitly opened vault; keep in memory only and dispose on lock, logout, or account change.</summary>
public sealed class V8UnlockedPasswordVault : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _body;
    private readonly Dictionary<(V8VaultSecretKind, Guid), (int Offset, int Length)> _entries;

    internal V8UnlockedPasswordVault(long revision, byte[] body,
        Dictionary<(V8VaultSecretKind, Guid), (int Offset, int Length)> entries)
        => (Revision, _body, _entries) = (revision, body, entries);

    public long Revision { get; }

    /// <summary>Returns only entry identifiers, never secret bytes.</summary>
    public IReadOnlyList<V8VaultEntryReference> ListEntries()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_body is null, this);
            return _entries.Keys.Select(key => new V8VaultEntryReference(key.Item1, key.Item2)).ToArray();
        }
    }

    /// <summary>The caller owns and must clear the returned copy.</summary>
    public byte[]? CopySecret(V8VaultSecretKind kind, Guid targetId)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_body is null, this);
            return _entries.TryGetValue((kind, targetId), out var range)
                ? _body.AsSpan(range.Offset, range.Length).ToArray() : null;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_body is not null) CryptographicOperations.ZeroMemory(_body);
            _body = null;
            _entries.Clear();
        }
    }
}

internal static class V8PasswordVaultCodec
{
    private static ReadOnlySpan<byte> Magic => "C8V\u0001"u8;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const int SaltLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int HeaderLength = 4 + SaltLength + NonceLength;
    private const int EntryLength = 1 + 16 + 2;
    private const int MaxEntries = 32;
    private const int MaxSecret = 1024;
    private const int MaxPlain = 32 * 1024 - HeaderLength - TagLength;

    internal static byte[] CopyPassword(ReadOnlySpan<byte> password)
    {
        if (password.Length is < 1 or > MaxSecret || !IsUtf8(password))
            throw new ArgumentException("Invalid vault passphrase.");
        return password.ToArray();
    }

    internal static byte[] EncodeEntries(IReadOnlyList<V8VaultSecret> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count > MaxEntries) throw new ArgumentException("Too many vault entries.");
        var selected = entries.ToArray();
        if (selected.Length > MaxEntries) throw new ArgumentException("Too many vault entries.");
        int length = 1;
        var keys = new HashSet<(V8VaultSecretKind, Guid)>();
        foreach (var entry in selected)
        {
            if (entry is null || !IsKindAndTarget(entry.Kind, entry.TargetId) || !keys.Add((entry.Kind, entry.TargetId))
                || entry.SecretUtf8.Length is < 1 or > MaxSecret)
                throw new ArgumentException("Invalid or repeated vault entry.");
            length += EntryLength + entry.SecretUtf8.Length;
        }
        if (length > MaxPlain) throw new ArgumentException("Vault data exceeds its size limit.");
        byte[] body = new byte[length];
        try
        {
            body[0] = (byte)selected.Length;
            int offset = 1;
            foreach (var entry in selected)
            {
                body[offset] = (byte)entry.Kind;
                entry.TargetId.TryWriteBytes(body.AsSpan(offset + 1, 16), bigEndian: true, out _);
                BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset + 17, 2), (ushort)entry.SecretUtf8.Length);
                entry.SecretUtf8.Span.CopyTo(body.AsSpan(offset + EntryLength));
                if (!IsUtf8(body.AsSpan(offset + EntryLength, entry.SecretUtf8.Length)))
                    throw new ArgumentException("Invalid vault entry.");
                offset += EntryLength + entry.SecretUtf8.Length;
            }
            return body;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(body);
            throw;
        }
    }

    internal static byte[] Seal(Guid deployment, string user, long revision, byte[] password, byte[] body)
    {
        if (body.Length is < 1 or > MaxPlain) throw new ArgumentException("Invalid vault payload.");
        byte[] result = new byte[HeaderLength + body.Length + TagLength];
        Magic.CopyTo(result);
        RandomNumberGenerator.Fill(result.AsSpan(4, SaltLength + NonceLength));
        byte[] aad = Scope(deployment, user, revision);
        byte[] key = Derive(password, result.AsSpan(4, SaltLength));
        try
        {
            Transform(true, key, result.AsSpan(4 + SaltLength, NonceLength), aad, body, result.AsSpan(HeaderLength));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static V8UnlockedPasswordVault Open(Guid deployment, string user, long revision, byte[] password, byte[] envelope)
    {
        if (envelope.Length is <= HeaderLength + TagLength or > 32 * 1024
            || !envelope.AsSpan(0, 4).SequenceEqual(Magic))
            throw new CryptographicException("Invalid vault data or passphrase.");
        byte[] aad = Scope(deployment, user, revision);
        byte[] key = Derive(password, envelope.AsSpan(4, SaltLength));
        byte[] body = new byte[envelope.Length - HeaderLength - TagLength];
        bool transferred = false;
        try
        {
            Transform(false, key, envelope.AsSpan(4 + SaltLength, NonceLength), aad, envelope.AsSpan(HeaderLength), body);
            var entries = Parse(body);
            var opened = new V8UnlockedPasswordVault(revision, body, entries);
            transferred = true;
            return opened;
        }
        catch (InvalidCipherTextException) { throw new CryptographicException("Invalid vault data or passphrase."); }
        finally
        {
            if (!transferred) CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static Dictionary<(V8VaultSecretKind, Guid), (int Offset, int Length)> Parse(byte[] body)
    {
        int total = body[0], offset = 1;
        var entries = new Dictionary<(V8VaultSecretKind, Guid), (int, int)>();
        if (total <= MaxEntries)
        {
            for (int i = 0; i < total; i++)
            {
                if (body.Length - offset < EntryLength) break;
                var kind = (V8VaultSecretKind)body[offset];
                var id = new Guid(body.AsSpan(offset + 1, 16), bigEndian: true);
                int length = BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(offset + 17, 2));
                offset += EntryLength;
                if (length is < 1 or > MaxSecret || length > body.Length - offset || !IsKindAndTarget(kind, id)
                    || !IsUtf8(body.AsSpan(offset, length)) || !entries.TryAdd((kind, id), (offset, length)))
                    break;
                offset += length;
            }
            if (entries.Count == total && offset == body.Length) return entries;
        }
        throw new CryptographicException("Invalid vault data or passphrase.");
    }

    private static bool IsKindAndTarget(V8VaultSecretKind kind, Guid id) => kind switch
    {
        V8VaultSecretKind.Communication => id == Guid.Empty,
        V8VaultSecretKind.Slot or V8VaultSecretKind.Volume => id != Guid.Empty,
        _ => false,
    };

    private static bool IsUtf8(ReadOnlySpan<byte> text)
    {
        try { StrictUtf8.GetCharCount(text); return true; }
        catch (DecoderFallbackException) { return false; }
    }

    private static byte[] Scope(Guid deployment, string user, long revision)
    {
        if (deployment == Guid.Empty || string.IsNullOrWhiteSpace(user) || StrictUtf8.GetByteCount(user) > 256 || revision <= 0)
            throw new ArgumentException("Invalid vault scope.");
        return V7BinaryEncoding.EncodeDomain("CistaNAS/v8/password-vault/v1",
            V7ContextField.String("deployment", deployment.ToString("N")),
            V7ContextField.String("user", user),
            V7ContextField.String("revision", revision.ToString(System.Globalization.CultureInfo.InvariantCulture)));
    }

    // Fixed v1 profile. No externally selected work factors or algorithm negotiation.
    private static byte[] Derive(byte[] password, ReadOnlySpan<byte> salt)
        => Argon2idKdf.Derive(password, salt.ToArray(), timeCost: 4, memoryKiB: 65536, parallelism: 4, length: 32);

    private static void Transform(bool encrypt, byte[] key, ReadOnlySpan<byte> nonce, byte[] aad,
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        var cipher = new GcmBlockCipher(new AesEngine());
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), TagLength * 8, nonce.ToArray(), aad));
        int written = cipher.ProcessBytes(input, output);
        if (written + cipher.DoFinal(output[written..]) != output.Length)
            throw new CryptographicException("Invalid vault data or passphrase.");
    }
}
