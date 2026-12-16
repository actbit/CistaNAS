using System.Security.Cryptography;
using System.Text;

namespace CistaNAS.Shared.Crypto;

public static class OrdinaryFileEntityTag
{
    public static string Format(Guid? contentId, DateTimeOffset created, DateTimeOffset modified,
        long offset, long length, string? chunkObjectId)
    {
        if (contentId is Guid id) return $"\"{id:N}\"";
        var text = FormattableString.Invariant(
            $"{created.UtcTicks}:{modified.UtcTicks}:{offset}:{length}:{chunkObjectId}");
        return $"\"legacy-{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))}\"";
    }
}
