using System.Security.Cryptography;
using System.Text.Json;
using CistaNAS.Web.Models;
using CistaNAS.Web.Volume;

namespace CistaNAS.Web.Services.V8;

/// <summary>Verify the visible encrypted legacy file references against an
/// exact stopped object inventory. Missing references must not be certified
/// merely because the same incomplete bytes were copied independently.
/// No object is created, removed or repaired by this verification.</summary>
internal static class V8LegacyE2eeReferenceVerifier
{
    internal sealed record ObjectDigest(long Bytes, string Sha256);
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true, MaxDepth = 64 };
    private const int MaxHeaderBytes = 4 * 1024 * 1024;
    private const int MaxCatalogBytes = 16 * 1024 * 1024;
    private const int MaxChunksPerFile = 100_000;

    internal static async Task VerifyAsync(IReadOnlyDictionary<string, ObjectDigest> inventory,
        Func<string, int, CancellationToken, Task<byte[]>> readExact, CancellationToken ct)
    {
        async Task<T> Read<T>(string key, int max) where T : class
        {
            if (!inventory.TryGetValue(key, out var expected) || expected.Bytes is < 1 || expected.Bytes > max)
                throw new InvalidDataException("A bounded referenced legacy metadata object is absent or oversized.");
            byte[] data = await readExact(key, checked((int)expected.Bytes), ct);
            if (data.LongLength != expected.Bytes || !string.Equals(Convert.ToHexString(SHA256.HashData(data)),
                    expected.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Legacy metadata differs from its stopped inventory.");
            try { return JsonSerializer.Deserialize<T>(data, Json) ?? throw new InvalidDataException("Missing legacy metadata."); }
            catch (JsonException e) { throw new InvalidDataException("Invalid legacy reference metadata.", e); }
        }

        var catalogs = new HashSet<string>(StringComparer.Ordinal);
        var nonChunkCatalogs = new HashSet<string>(StringComparer.Ordinal);
        foreach (string key in inventory.Keys)
        {
            string[] parts = key.Split('/');
            if (parts.Length != 2) continue;
            if (parts[1] == VolumeHeader.FileName)
            {
                var header = await Read<VolumeHeader>(key, MaxHeaderBytes);
                if (header.IsE2ee)
                {
                    string catalog=parts[0]+"/catalog-e2ee.json";
                    if(header.StorageMode=="chunk")catalogs.Add(catalog);
                    else nonChunkCatalogs.Add(catalog);
                }
            }
            else if (parts[1] == "catalog-e2ee.json")
                catalogs.Add(key);
        }

        foreach (string key in catalogs.Except(nonChunkCatalogs,StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            string volume = key[..key.IndexOf('/')];
            var header = await Read<VolumeHeader>(volume+"/"+VolumeHeader.FileName,MaxHeaderBytes);
            if(!header.IsE2ee || header.StorageMode!="chunk")
                throw new InvalidDataException("Legacy E2EE catalog has no matching chunk-mode volume.");
            var catalog = await Read<E2eeCatalog>(key, MaxCatalogBytes);
            if (catalog.Files is null || catalog.Revision < 0)
                throw new InvalidDataException("Invalid legacy E2EE catalog.");
            foreach (var (id, entry) in catalog.Files)
            {
                ct.ThrowIfCancellationRequested();
                if (entry is null || id != entry.FileId || !SafeSegment(id))
                    throw new InvalidDataException("Invalid legacy E2EE file reference.");
                // Uncommitted uploads are not published content. Copy their
                // present objects as before; do not manufacture missing data.
                if (entry.UploadPending) continue;
                if (entry.NeedsRepair || entry.ChunkCount is < 0 or > MaxChunksPerFile
                    || entry.EncryptedLength < 0 || entry.ChunkSizes is null || entry.ChunkSizes.Count != entry.ChunkCount
                    || entry.ChunkObjectIds is null || entry.ChunkObjectIds.Count > entry.ChunkCount
                    || entry.ChunkHashes is null || entry.ChunkHashes.Count > entry.ChunkCount)
                    throw new InvalidDataException("Legacy E2EE committed metadata is incomplete.");
                long total = 0;
                for (int i = 0; i < entry.ChunkCount; i++)
                {
                    string objectId = i < entry.ChunkObjectIds.Count && !string.IsNullOrEmpty(entry.ChunkObjectIds[i])
                        ? entry.ChunkObjectIds[i] : id;
                    if (!E2eeCatalogShadowImport.IsObjectId(id, objectId)) throw new InvalidDataException("Invalid legacy chunk object identity.");
                    string chunkKey = FormattableString.Invariant($"{volume}/chunks/{objectId}/{i:D5}");
                    int size = entry.ChunkSizes[i];
                    if (size <= 0 || !inventory.TryGetValue(chunkKey, out var actual) || actual.Bytes != size)
                        throw new InvalidDataException("A committed legacy E2EE chunk is absent or differs in length.");
                    // Older catalog formats may lack a stored digest. Preserve
                    // those bytes exactly via inventory; never ignore a digest
                    // that is present, and never update an old source catalog.
                    if (i < entry.ChunkHashes.Count && !string.IsNullOrWhiteSpace(entry.ChunkHashes[i])
                        && !string.Equals(entry.ChunkHashes[i], actual.Sha256, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("A committed legacy E2EE chunk differs from its stored SHA-256.");
                    total = checked(total + size);
                }
                if (total != entry.EncryptedLength)
                    throw new InvalidDataException("Legacy E2EE committed length differs from its chunk references.");
            }
        }
    }

    private static bool SafeSegment(string value) => !string.IsNullOrWhiteSpace(value)
        && value is not "." and not ".." && !value.Any(c => c is '/' or '\\' || char.IsControl(c));
}
