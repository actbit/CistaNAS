using CistaNAS.Web.Storage;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class CanonicalStorageAdmissionTests
{
    [Fact]
    public async Task RealLocalStoreCompareExchangeAdmitsOnlyOneExpectedGeneration()
    {
        string root = Directory.CreateTempSubdirectory("canonical-storage-admission-").FullName;
        try
        {
            await ExerciseAsync(new LocalStorageProvider(root), new LocalStorageProvider(root));
            Console.WriteLine("CANONICAL_WRAP_LOCAL_STORAGE_ADMISSION SINGLE_CREATE SINGLE_EXCHANGE STALE_REFUSED PERSISTED");
        }
        finally { Directory.Delete(root, true); }
    }

    internal static async Task ExerciseAsync(IStorageProvider first, IStorageProvider second)
    {
        byte[] a = Guid.NewGuid().ToByteArray(), b = Guid.NewGuid().ToByteArray();
        var start = await Task.WhenAll(
            CanonicalStorageAdmission.CompareExchangeAsync(first, null, a, default),
            CanonicalStorageAdmission.CompareExchangeAsync(second, null, b, default));
        Assert.Single(start.Where(x => x));
        byte[] winning = start[0] ? a : b;
        Assert.Equal(winning, await second.ReadAsync(CanonicalStorageAdmission.Key));
        Assert.False(await CanonicalStorageAdmission.CompareExchangeAsync(second, null, Guid.NewGuid().ToByteArray(), default));
        byte[] c = Guid.NewGuid().ToByteArray(), d = Guid.NewGuid().ToByteArray();
        var next = await Task.WhenAll(
            CanonicalStorageAdmission.CompareExchangeAsync(first, winning, c, default),
            CanonicalStorageAdmission.CompareExchangeAsync(second, winning, d, default));
        Assert.Single(next.Where(x => x));
        byte[] newest = next[0] ? c : d;
        Assert.Equal(newest, await first.ReadAsync(CanonicalStorageAdmission.Key));
        Assert.False(await CanonicalStorageAdmission.CompareExchangeAsync(first, winning, a, default));
        Assert.Equal(newest, await second.ReadAsync(CanonicalStorageAdmission.Key));
    }
}
