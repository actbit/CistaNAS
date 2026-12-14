using CistaNAS.Web.Storage;

namespace CistaNAS.Tests;

public sealed class LocalStorageAtomicReplaceTests
{
    [Fact]
    public async Task WriteAtomicAsync_RetriesWindowsSharingDenialWithoutRemovingOldBlob()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Directory.CreateTempSubdirectory("cistanas-atomic-replace-");
        try
        {
            const string blob = "volume.journal";
            string path = Path.Combine(directory.FullName, blob);
            byte[] oldContent = [1, 2, 3];
            byte[] newContent = [4, 5, 6, 7];
            await File.WriteAllBytesAsync(path, oldContent);
            var provider = new LocalStorageProvider(directory.FullName);
            using var source = new MemoryStream(newContent);

            Task write;
            byte[] visibleContent = new byte[oldContent.Length];
            bool finishedWhileBlocked;
            // A reader outside this process's blob gate is equivalent to this
            // Windows handle, which allows reads but does not grant delete access.
            using (var reader = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                write = provider.WriteAtomicAsync(blob, source);
                await Task.Delay(100);
                finishedWhileBlocked = write.IsCompleted;
                reader.ReadExactly(visibleContent);
            }

            await write;
            Assert.False(finishedWhileBlocked);
            Assert.Equal(oldContent, visibleContent);
            Assert.Equal(newContent, await File.ReadAllBytesAsync(path));
            Assert.Empty(Directory.EnumerateFiles(directory.FullName, "*.tmp-*"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
