using CistaNAS.Web.Storage;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8WriterStorageAdmissionTests
{
    [Fact]
    public async Task LocalMarkerHasExclusiveWritesAndIndependentLegacyAdmission()
    {
        string root = Directory.CreateTempSubdirectory("v8-writer-storage-admission-").FullName;
        try
        {
            var ordinary = new LocalStorageProvider(root);
            Assert.False(V8WriterStorageAdmission.IsSupported(ordinary));
            await Assert.ThrowsAsync<NotSupportedException>(() => V8WriterStorageAdmission.QualifyAsync(ordinary, default));
            var first = new LocalStorageProvider(root, enableImmutableCreate: true);
            var second = new LocalStorageProvider(root, enableImmutableCreate: true);
            byte[] legacy = Guid.NewGuid().ToByteArray();
            Assert.True(await CanonicalStorageAdmission.CompareExchangeAsync(ordinary, null, legacy, default));
            var final = await ExerciseAsync(first, second);
            Assert.Equal(legacy, await ordinary.ReadAsync(CanonicalStorageAdmission.Key));
            Assert.Equal(final, await V8WriterStorageAdmission.ReadAsync(ordinary, default));
            await Assert.ThrowsAsync<NotSupportedException>(() => V8WriterStorageAdmission.CompareExchangeAsync(
                ordinary, final, Guid.NewGuid().ToByteArray(), default));
        }
        finally { Directory.Delete(root, true); } // only the isolated test directory
    }

    internal static async Task<byte[]> ExerciseAsync(IStorageProvider first, IStorageProvider second)
    {
        Assert.True(V8WriterStorageAdmission.IsSupported(first));
        Assert.True(V8WriterStorageAdmission.IsSupported(second));
        Assert.Null(await V8WriterStorageAdmission.ReadAsync(first, default));
        await Assert.ThrowsAsync<ArgumentException>(() => V8WriterStorageAdmission.CompareExchangeAsync(first, null, [], default));
        await Assert.ThrowsAsync<ArgumentException>(() => V8WriterStorageAdmission.CompareExchangeAsync(first, null,
            new byte[V8WriterStorageAdmission.MaxBytes + 1], default));
        byte[] a = Guid.NewGuid().ToByteArray(), b = Guid.NewGuid().ToByteArray();
        var start = await Task.WhenAll(V8WriterStorageAdmission.CompareExchangeAsync(first, null, a, default),
            V8WriterStorageAdmission.CompareExchangeAsync(second, null, b, default));
        Assert.Single(start.Where(x => x));
        byte[] winning = start[0] ? a : b;
        Assert.Equal(winning, await V8WriterStorageAdmission.ReadAsync(second, default));
        Assert.False(await V8WriterStorageAdmission.CompareExchangeAsync(second, null, Guid.NewGuid().ToByteArray(), default));
        byte[] c = Guid.NewGuid().ToByteArray(), d = Guid.NewGuid().ToByteArray();
        var changes = await Task.WhenAll(V8WriterStorageAdmission.CompareExchangeAsync(first, winning, c, default),
            V8WriterStorageAdmission.CompareExchangeAsync(second, winning, d, default));
        Assert.Single(changes.Where(x => x));
        byte[] latest = changes[0] ? c : d;
        Assert.Equal(latest, await V8WriterStorageAdmission.ReadAsync(first, default));
        Assert.False(await V8WriterStorageAdmission.CompareExchangeAsync(first, winning, a, default));
        Assert.Equal(latest, await V8WriterStorageAdmission.ReadAsync(second, default));
        return latest;
    }
}
