namespace CistaNAS.Shared.Crypto.V6;

/// <summary>
/// クライアント–サーバー間でのみ使う Camellia ラッパーの認証コンテキスト。
/// Payload はサーバーが平文化するファイル内容ではなく、内側の E2EE チャンクである。
/// </summary>
public sealed record V6TransportChunkContext(
    string GroupName,
    string VolumeId,
    string FileId,
    int ChunkIndex,
    int Revision,
    int E2eeKeyEpoch,
    int GroupKeyEpoch,
    int PayloadLength,
    string CipherSuiteId = V6Constants.TransportCipherSuiteId)
{
    public void Validate()
    {
        V6Constants.ValidateIdentifier(GroupName, nameof(GroupName), V6Constants.MaxGroupNameLength);
        V6Constants.ValidateIdentifier(VolumeId, nameof(VolumeId));
        V6Constants.ValidateIdentifier(FileId, nameof(FileId));
        if (ChunkIndex < 0) throw new ArgumentOutOfRangeException(nameof(ChunkIndex));
        if (Revision < 0) throw new ArgumentOutOfRangeException(nameof(Revision));
        if (E2eeKeyEpoch < 0) throw new ArgumentOutOfRangeException(nameof(E2eeKeyEpoch));
        if (GroupKeyEpoch < 1) throw new ArgumentOutOfRangeException(nameof(GroupKeyEpoch));
        if (PayloadLength < 1 || PayloadLength > V6Constants.MaxTransportMessageLength)
            throw new ArgumentOutOfRangeException(nameof(PayloadLength));
        if (!string.Equals(CipherSuiteId, V6Constants.TransportCipherSuiteId, StringComparison.Ordinal))
            throw new InvalidDataException($"未知の v6 transport cipher suite です: {CipherSuiteId}");
    }
}

public sealed class V6TransportEnvelope
{
    public required V6TransportChunkContext Context { get; init; }
    public required byte[] Nonce { get; init; }
    public required byte[] Ciphertext { get; init; }
    public required byte[] Tag { get; init; }
}

