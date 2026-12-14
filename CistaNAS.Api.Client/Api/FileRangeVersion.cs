using System.Net.Http.Headers;

namespace CistaNAS.Client.Api;

/// <summary>Pins successive reads of one opened stream to the first response's strong entity tag.</summary>
public sealed class FileRangeVersion
{
    private EntityTagHeaderValue? _entityTag;

    internal EntityTagHeaderValue? EntityTag => Volatile.Read(ref _entityTag);

    internal void Verify(EntityTagHeaderValue? tag)
    {
        if (tag is null || tag.IsWeak || tag == EntityTagHeaderValue.Any)
            throw new IOException("サーバーがファイルの版を返しません。CistaNAS サーバーを更新してください。");

        var pinned = Interlocked.CompareExchange(ref _entityTag, tag, null);
        if (pinned is not null && !pinned.Equals(tag))
            throw new IOException("表示中にファイルが置き換えられました。開き直してください。");
    }
}
