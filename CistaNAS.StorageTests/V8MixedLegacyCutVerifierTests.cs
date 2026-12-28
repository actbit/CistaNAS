using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Xunit;

namespace CistaNAS.StorageTests;

public sealed class V8MixedLegacyCutVerifierTests
{
    [Fact]
    public async Task LegacySeparateObjectCopyChecksExactNamesBytesAndBudgetWithoutWritingSource()
    {
        var root = Directory.CreateTempSubdirectory("qa-mixed-legacy-cut-");
        try
        {
            var source = new LocalStorageProvider(Path.Combine(root.FullName, "source"));
            var restored = new LocalStorageProvider(Path.Combine(root.FullName, "restored"));
            string[] names = ["legacy-v7/catalog.json", "legacy-v7/chunks/file-1.bin", "legacy-v7/empty"];
            byte[][] data = ["synthetic encrypted catalogue"u8.ToArray(), Enumerable.Range(0, 131073).Select(i => (byte)(i * 13)).ToArray(), []];
            foreach (int i in Enumerable.Range(0, names.Length))
            {
                await source.WriteAsync(names[i], new MemoryStream(data[i], writable: false));
                await restored.WriteAsync(names[i], new MemoryStream(data[i], writable: false));
            }
            long bytes = data.Sum(x => (long)x.Length);
            var before = await V8MixedLegacyCutVerifier.ComputeObjectsAsync(source, bytes);
            Assert.Equal(3, before.Objects); Assert.Equal(bytes, before.Bytes);
            Assert.Equal(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restored, bytes));
            string copied = Path.Combine(root.FullName, "verified-copy");
            var budget = new V8PairVerificationBudget(bytes, TimeSpan.FromSeconds(20));
            Assert.Equal(before, await V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(source, copied, budget));
            Assert.Equal(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(new LocalStorageProvider(copied), bytes));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(source, copied, budget));
            string insufficient = Path.Combine(root.FullName, "insufficient");
            await Assert.ThrowsAsync<InvalidDataException>(() => V8MixedLegacyCutVerifier.CopyStoppedObjectsAsync(source, insufficient, new V8PairVerificationBudget(bytes - 1, TimeSpan.FromSeconds(20))));
            Assert.False(Directory.Exists(insufficient));
            // Qualification metadata is never accepted in detached retained copies.
            await restored.WriteAsync(".v8-writer-admission.probe", new MemoryStream("V8P1"u8.ToArray()));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8MixedLegacyCutVerifier.ComputeObjectsAsync(restored, bytes));
            await restored.DeleteAsync(".v8-writer-admission.probe");
            // An equal-size modification, removed object, and an extra name must all fail equality.
            byte[] changed = data[1].ToArray(); changed[0] ^= 1;
            await restored.WriteAsync(names[1], new MemoryStream(changed));
            Assert.NotEqual(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restored, bytes));
            await restored.WriteAsync(names[1], new MemoryStream(data[1]));
            await restored.DeleteAsync(names[2]);
            Assert.NotEqual(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restored, bytes));
            await restored.WriteAsync(names[2], new MemoryStream());
            await restored.WriteAsync("legacy-v7/unexpected", new MemoryStream());
            Assert.NotEqual(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(restored, bytes));
            await Assert.ThrowsAsync<InvalidDataException>(() => V8MixedLegacyCutVerifier.ComputeObjectsAsync(source, bytes - 1));
            Assert.Equal(before, await V8MixedLegacyCutVerifier.ComputeObjectsAsync(source, bytes));
            foreach (int i in Enumerable.Range(0, names.Length)) Assert.Equal(data[i], await source.ReadAsync(names[i]));
        }
        finally { root.Delete(recursive: true); }
    }
}
