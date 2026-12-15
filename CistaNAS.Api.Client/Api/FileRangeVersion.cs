using System.Net.Http.Headers;

namespace CistaNAS.Client.Api;

/// <summary>Pins successive reads of one opened stream to the first response's strong entity tag.</summary>
public sealed class FileRangeVersion
{
    private EntityTagHeaderValue? _entityTag;
    private readonly long? _expectedLength;

    public FileRangeVersion() { }

    /// <summary>Also pins the total length to metadata read before opening the stream.</summary>
    public FileRangeVersion(long expectedLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(expectedLength);
        _expectedLength = expectedLength;
    }

    internal EntityTagHeaderValue? EntityTag => Volatile.Read(ref _entityTag);

    internal void Verify(EntityTagHeaderValue? tag, long? totalLength)
    {
        if (_expectedLength.HasValue && totalLength != _expectedLength)
            throw new IOException("表示中にファイルサイズが変更されたか、確認できませんでした。開き直してください。");
        if (tag is null || tag.IsWeak || tag == EntityTagHeaderValue.Any)
            throw new IOException("サーバーがファイルの版を返しません。CistaNAS サーバーを更新してください。");

        var pinned = Interlocked.CompareExchange(ref _entityTag, tag, null);
        if (pinned is not null && !pinned.Equals(tag))
            throw new IOException("表示中にファイルが置き換えられました。開き直してください。");
    }
}
