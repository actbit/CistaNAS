using System.Security.Cryptography;
using Xunit;

namespace CistaNAS.Tests;

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    private const string LegacyNativeVolume = "group__qa-old-v7-mixed";
    private static void ExerciseLegacyNativeBoundaryFiles(string mount, int iteration)
    {
        int[] lengths = [0, 1, 1048575, 1048576, 1048577, 2097151, 2097152, 2097153];
        for (int i = 0; i < lengths.Length; i++)
        {
            string path = Path.Combine(mount, $"v7-native-risk-{i + 1:D3}.bin");
            byte[] expected = Enumerable.Range(0, lengths[i]).Select(n => unchecked((byte)(n * 53 + (n >> 10) * 17 + i * 23 + 3))).ToArray();
            if (iteration == 0)
            {
                using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                if (expected.Length > 0) RandomAccess.Write(write, expected, 0);
                RandomAccess.FlushToDisk(write);
            }
            Assert.True(File.Exists(path), $"V7 native risk R-{i + 1:D3} missing after iteration {iteration}"); Assert.False(Directory.Exists(path));
            using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Assert.Equal(expected.LongLength, RandomAccess.GetLength(read));
            byte[] actual = new byte[expected.Length];
            for (int at = 0; at < actual.Length;)
            {
                int count = RandomAccess.Read(read, actual.AsSpan(at), at);
                Assert.InRange(count, 1, actual.Length - at); at += count;
            }
            byte[] eof = [0x7b];
            Assert.Equal(0, RandomAccess.Read(read, eof, actual.LongLength));
            // Native Windows may zero-fill the caller buffer on a successful EOF.
            // The OS read count (zero) is the contract; exact file bytes are checked below.
            if (!OperatingSystem.IsWindows()) Assert.Equal(new byte[] { 0x7b }, eof);
            Assert.Equal(expected, actual);
            Console.WriteLine($"V7_RISK_NATIVE_SIZE ID=R-{i + 1:D3} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))} ITERATION={iteration} EOF");
        }
        string folder = Path.Combine(mount, "v7-native-empty-folder");
        if (iteration == 0) Directory.CreateDirectory(folder);
        Assert.True(Directory.Exists(folder)); Assert.False(File.Exists(folder));
        Assert.Empty(Directory.EnumerateFileSystemEntries(folder));
        string absent = Path.Combine(mount, "v7-native-absent");
        Assert.False(File.Exists(absent)); Assert.False(Directory.Exists(absent));
        Console.WriteLine("V7_RISK_NATIVE_EMPTY_FILE_FOLDER_ABSENT_DISTINCT");
    }

    // Only invoked from the explicit disposable native GUI risk profile.
    private static bool NativeConcurrentRiskRequested =>
        Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_CONFLICT") == "1";

    private static byte[] NativeConcurrentOracle(int id, int generation)
    {
        const int page = 1048576;
        byte[] bytes = new byte[2 * page + 1];
        for (int n = 0; n < bytes.Length; n++)
            bytes[n] = unchecked((byte)(n * 37 + (n >> 11) * 19 + id * 13 + 7));
        if (generation >= 2) bytes[12345] ^= 0xff;
        if (generation >= 3) bytes[page + 77] ^= 0xff;
        return bytes;
    }

    // Primary path is the real GUI's mount; peer is a different native mount
    // with a separate ordinary authenticated login, not another handle
    // sharing the primary projection. Both bind the same G1 before either flush.
    private static async Task ExerciseNativeConcurrentRisksAsync(string primary, int iteration,
        Func<Func<string, Task>, bool, Task> withPeer)
    {
        int[] ids = [68, 69];
        if (iteration == 1)
        {
            foreach (int id in ids)
            {
                string name = $"risk-random-{id:D3}.bin";
                string a = Path.Combine(primary, name);
                await withPeer(peer =>
                {
                    string b = Path.Combine(peer, name);
                    byte[] initial = NativeConcurrentOracle(id, 1), winning = NativeConcurrentOracle(id, 2);
                    Assert.Equal(initial, File.ReadAllBytes(a));
                    Assert.Equal(initial, File.ReadAllBytes(b));
                    using var winner = File.OpenHandle(a, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    using var loser = File.OpenHandle(b, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    int loserOffset = id == 68 ? 12345 : 1048576 + 77;
                    // Reverse the order of the dirty writes across both cases.
                    if (id == 69) RandomAccess.Write(loser, new[] { (byte)(initial[loserOffset] ^ 0x55) }, loserOffset);
                    RandomAccess.Write(winner, new[] { winning[12345] }, 12345);
                    if (id == 68) RandomAccess.Write(loser, new[] { (byte)(initial[loserOffset] ^ 0x55) }, loserOffset);
                    RandomAccess.FlushToDisk(winner);
                    Assert.ThrowsAny<IOException>(() => RandomAccess.FlushToDisk(loser));
                    // Reverse close order as well. Failed close must not
                    // silently overwrite the winner or merge the losing dirty page.
                    if (id == 68) { loser.Dispose(); winner.Dispose(); }
                    else { winner.Dispose(); loser.Dispose(); }
                    Assert.Equal(winning, File.ReadAllBytes(a));
                    // FUSE permits a fresh read after the explicit failed flush.
                    // Windows intentionally latches a close-failure and refuses
                    // all future opens until detached; the helper verifies that
                    // status instead of expecting reads through the failed mount.
                    if (!OperatingSystem.IsWindows()) Assert.Equal(winning, File.ReadAllBytes(b));
                    return Task.CompletedTask;
                }, true);
                // A genuinely new login/mount must be able to read the winner
                // after the loser has been detached. Do not reopen the failed
                // Windows instance or bypass its close-failure latch.
                byte[] confirmed = NativeConcurrentOracle(id, 2);
                await withPeer(peer =>
                {
                    Assert.Equal(confirmed, File.ReadAllBytes(Path.Combine(peer, name)));
                    return Task.CompletedTask;
                }, false);
                Console.WriteLine($"V8_RISK_NATIVE_CONCURRENT ID=R-{id:D3} TWO_NATIVE_MOUNTS TWO_DIRTY_G1 WINNER_G2 LOSER_FLUSH_IO_ERROR FULL_SHA={Convert.ToHexString(SHA256.HashData(confirmed))} FRESH_PEER_REMOUNT");
            }
        }
        foreach (int id in ids)
        {
            string path = Path.Combine(primary, $"risk-random-{id:D3}.bin");
            byte[] expected = NativeConcurrentOracle(id, iteration + 1);
            if (iteration == 0)
            {
                using var file = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(file, expected, 0);
                RandomAccess.FlushToDisk(file);
            }
            else if (iteration == 2)
            {
                using var file = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(file, new[] { expected[1048576 + 77] }, 1048576 + 77);
                RandomAccess.FlushToDisk(file);
            }
            VerifyHandleRisk(path, id, iteration, expected);
        }
    }

    private static bool NativeMoveSaveRiskRequested =>
        Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_MOVE_SAVE") == "1";

    // R074: a peer opened by stable file ID before the rename may publish to
    // that ID, but must never recreate the stale name or lose the edit.
    private static async Task ExerciseNativeMoveSaveRiskAsync(string primary, int iteration,
        Func<Func<string, Task>, bool, Task> withPeer)
    {
        const int id = 74;
        const string oldName = "risk-random-074.bin", newName = "risk-random-074-moved.bin";
        string oldPath = Path.Combine(primary, oldName), newPath = Path.Combine(primary, newName);
        byte[] expected = NativeConcurrentOracle(id, iteration + 1);
        if (iteration == 0)
        {
            using (var writer = File.OpenHandle(oldPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                RandomAccess.Write(writer, expected, 0);
                RandomAccess.FlushToDisk(writer);
            }
            VerifyHandleRisk(oldPath, id, 0, expected);
        }
        else if (iteration == 1)
        {
            await withPeer(peer =>
            {
                string staleName = Path.Combine(peer, oldName);
                Assert.Equal(NativeConcurrentOracle(id, 1), File.ReadAllBytes(staleName));
                using var stale = File.OpenHandle(staleName, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                RandomAccess.Write(stale, expected.AsSpan(12345, 1), 12345);
                File.Move(oldPath, newPath);
                Assert.False(File.Exists(oldPath));
                Assert.True(File.Exists(newPath));
                RandomAccess.FlushToDisk(stale);
                return Task.CompletedTask;
            }, false);
            await withPeer(peer =>
            {
                Assert.False(File.Exists(Path.Combine(peer, oldName)));
                VerifyHandleRisk(Path.Combine(peer, newName), id, 1, expected);
                return Task.CompletedTask;
            }, false);
            Console.WriteLine("V8_RISK_NATIVE_MOVE_SAVE ID=R-074 PEER_DIRTY_BEFORE_RENAME SAME_ID_SAVE NEW_NAME_ONLY FRESH_PEER_REMOUNT");
        }
        else
        {
            Assert.False(File.Exists(oldPath));
            using (var writer = File.OpenHandle(newPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                RandomAccess.Write(writer, expected.AsSpan(1048576 + 77, 1), 1048576 + 77);
                RandomAccess.FlushToDisk(writer);
            }
            VerifyHandleRisk(newPath, id, 2, expected);
        }
    }

    private static bool NativeDeleteSaveRiskRequested =>
        Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_DELETE_SAVE") == "1";

    // R075: hold a dirty predecessor on a distinct normal login/mount,
    // unlink its file by stable identity and recreate the same portable name.
    // A stale save must fail, never target the replacement by name.
    private static async Task ExerciseNativeDeleteSaveRiskAsync(string primary, int iteration,
        Func<Func<string, Task>, bool, Task> withPeer)
    {
        const int id = 75;
        const string name = "risk-random-075.bin";
        string path = Path.Combine(primary, name);
        byte[] old = NativeConcurrentOracle(175, 1);
        byte[] expected = NativeConcurrentOracle(id, iteration + 1);
        if (iteration == 0)
        {
            using (var writer = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                RandomAccess.Write(writer, old, 0);
                RandomAccess.FlushToDisk(writer);
            }
            Assert.Equal(old, File.ReadAllBytes(path));
            Console.WriteLine($"V8_RISK_NATIVE_DELETE_SAVE_OLD_NATIVE ID=R-075 SHA={Convert.ToHexString(SHA256.HashData(old))}");
        }
        else if (iteration == 1)
        {
            byte[] replacement = NativeConcurrentOracle(id, 1);
            await withPeer(peer =>
            {
                string staleName = Path.Combine(peer, name);
                Assert.Equal(old, File.ReadAllBytes(staleName));
                using var stale = File.OpenHandle(staleName, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                RandomAccess.Write(stale, new[] { (byte)(old[12345] ^ 0x55) }, 12345);
                File.Delete(path);
                Assert.False(File.Exists(path));
                using (var writer = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    RandomAccess.Write(writer, replacement, 0);
                    RandomAccess.FlushToDisk(writer);
                }
                VerifyHandleRisk(path, id, 0, replacement);
                Assert.ThrowsAny<IOException>(() => RandomAccess.FlushToDisk(stale));
                return Task.CompletedTask;
            }, true);
            await withPeer(peer =>
            {
                Assert.Equal(replacement, File.ReadAllBytes(Path.Combine(peer, name)));
                return Task.CompletedTask;
            }, false);
            Assert.Equal(replacement, File.ReadAllBytes(path));
            Console.WriteLine("V8_RISK_NATIVE_DELETE_SAVE ID=R-075 PEER_DIRTY_BEFORE_UNLINK SAME_NAME_RECREATED STALE_FLUSH_IO_ERROR NEW_BYTES_ONLY FRESH_PEER_REMOUNT");
            using (var writer = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                RandomAccess.Write(writer, expected.AsSpan(12345, 1), 12345);
                RandomAccess.FlushToDisk(writer);
            }
            VerifyHandleRisk(path, id, 1, expected);
        }
        else
        {
            using (var writer = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                RandomAccess.Write(writer, expected.AsSpan(1048576 + 77, 1), 1048576 + 77);
                RandomAccess.FlushToDisk(writer);
            }
            VerifyHandleRisk(path, id, 2, expected);
        }
    }

    private static bool NativeFolderCreateRaceRequested =>
        Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_FOLDER_CREATE") == "1";

    // Both orderings: a dirty initial child's durable draft fences moving
    // its parent; after completion the move may win, so a stale peer cannot
    // create another child through the old path. No failed staged body is
    // silently republished under a different name or identity.
    private static async Task ExerciseNativeFolderCreateRaceAsync(string primary, int iteration,
        Func<Func<string, Task>, bool, Task> withPeer)
    {
        const int id = 76;
        const string oldParent = "risk-parent-076", newParent = "risk-parent-076-moved", name = "risk-random-076.bin";
        string oldDir = Path.Combine(primary, oldParent), newDir = Path.Combine(primary, newParent);
        if (iteration == 0)
        {
            Directory.CreateDirectory(oldDir);
            Assert.True(Directory.Exists(oldDir));
            Assert.Empty(Directory.EnumerateFileSystemEntries(oldDir));
            return;
        }
        if (iteration == 1)
        {
            byte[] first = NativeConcurrentOracle(id, 1);
            await withPeer(peer =>
            {
                string child = Path.Combine(peer, oldParent, name);
                using (var pending = File.OpenHandle(child, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    RandomAccess.Write(pending, first, 0);
                    // The other native mount has no local dirty handle. Its
                    // move has to be rejected by the server's pending-name fence.
                    Assert.ThrowsAny<IOException>(() => Directory.Move(oldDir, newDir));
                    Assert.True(Directory.Exists(oldDir));
                    Assert.False(Directory.Exists(newDir));
                    RandomAccess.FlushToDisk(pending);
                }
                VerifyHandleRisk(child, id, 0, first);
                Console.WriteLine("V8_RISK_NATIVE_FOLDER_CREATE ID=R-076 DIRTY_CHILD_FIRST PARENT_MOVE_EXPLICIT_CONFLICT CHILD_G1_CONFIRMED");
                return Task.CompletedTask;
            }, false);
            await withPeer(peer =>
            {
                // Re-authenticate the mover after the child's publication.
                // The original primary remains the stale peer. A stale
                // namespace can fail closed instead of moving a newer tree.
                string peerOld = Path.Combine(peer, oldParent), peerNew = Path.Combine(peer, newParent);
                Assert.Equal(first, File.ReadAllBytes(Path.Combine(peerOld, name)));
                Console.WriteLine("V8_RISK_NATIVE_FOLDER_CREATE FRESH_MOVER_START");
                try { Directory.Move(peerOld, peerNew); }
                catch (IOException)
                {
                    Console.WriteLine($"V8_RISK_NATIVE_FOLDER_CREATE FRESH_MOVER_FAILED OLD_EXISTS={Directory.Exists(peerOld)} NEW_EXISTS={Directory.Exists(peerNew)}");
                    throw;
                }
                Assert.False(Directory.Exists(peerOld));
                Assert.True(Directory.Exists(peerNew));
                Assert.ThrowsAny<IOException>(() =>
                {
                    using var stale = File.OpenHandle(Path.Combine(oldDir, "stale-child.bin"),
                        FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                });
                Console.WriteLine("V8_RISK_NATIVE_FOLDER_CREATE ID=R-076 PARENT_MOVE_FIRST STALE_CHILD_CREATE_EXPLICIT_ERROR");
                return Task.CompletedTask;
            }, false);
            await withPeer(peer =>
            {
                string renamed = Path.Combine(peer, newParent, name);
                Assert.False(Directory.Exists(Path.Combine(peer, oldParent)));
                Assert.False(File.Exists(Path.Combine(peer, newParent, "stale-child.bin")));
                Assert.Equal(first, File.ReadAllBytes(renamed));
                byte[] second = NativeConcurrentOracle(id, 2);
                using (var writer = File.OpenHandle(renamed, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    RandomAccess.Write(writer, second.AsSpan(12345, 1), 12345);
                    RandomAccess.FlushToDisk(writer);
                }
                VerifyHandleRisk(renamed, id, 1, second);
                return Task.CompletedTask;
            }, false);
            return;
        }
        Assert.False(Directory.Exists(oldDir));
        Assert.False(File.Exists(Path.Combine(newDir, "stale-child.bin")));
        string final = Path.Combine(newDir, name);
        byte[] third = NativeConcurrentOracle(id, 3);
        using (var writer = File.OpenHandle(final, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            RandomAccess.Write(writer, third.AsSpan(1048576 + 77, 1), 1048576 + 77);
            RandomAccess.FlushToDisk(writer);
        }
        VerifyHandleRisk(final, id, 2, third);
    }

    private static void ExerciseNativeRandomRisks(string mount, int iteration)
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_OPEN_MOVE") == "1")
        {
            ExerciseNativeOpenMoveRisks(mount, iteration);
            return;
        }
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_NOOP_OVERFLOW") == "1")
        {
            ExerciseNativeNoopOverflowRisks(mount, iteration);
            return;
        }
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_HANDLES") == "1")
        {
            ExerciseNativeHandleRisks(mount, iteration);
            return;
        }
        if (Environment.GetEnvironmentVariable("CISTANAS_QA_PG_GUI_RISK_TRUNCATE") == "1")
        {
            ExerciseNativeTruncateRisks(mount, iteration);
            return;
        }
        const int page = 1048576;
        int[] ids = [21, 22, 23, 24, 25, 26, 27, 29];
        foreach (int id in ids)
        {
            int initialLength = id == 25 ? 10 * page + 37 : 2 * page + 1;
            string path = Path.Combine(mount, $"risk-random-{id:D3}.bin");
            byte[] oracle = new byte[initialLength];
            for (int n = 0; n < oracle.Length; n++)
                oracle[n] = unchecked((byte)(n * 37 + (n >> 11) * 19 + id * 13 + 7));
            if (iteration >= 1) oracle[12345] ^= 0xff;
            int offset = id switch
            {
                21 => page, 22 => page - 1, 23 => initialLength - 1, 24 => 0,
                25 => 5 * page + 777, 26 => page, 27 => initialLength, 29 => initialLength + page,
                _ => throw new InvalidOperationException()
            };
            int count = id switch { 22 => 2, 25 or 29 => 4096, 26 => 0, _ => 1 };
            byte[] patch = new byte[count];
            for (int n = 0; n < patch.Length; n++)
                patch[n] = offset + n < oracle.Length ? (byte)(oracle[offset+n] ^ 0xff)
                    : unchecked((byte)(n * 31 + id + 1));
            if (iteration == 0)
            {
                using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle, 0);
                RandomAccess.FlushToDisk(write);
            }
            else if (iteration == 1)
            {
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle.AsSpan(12345, 1), 12345);
                RandomAccess.FlushToDisk(write);
            }
            else
            {
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, patch, offset);
                RandomAccess.FlushToDisk(write);
                if (offset + count > oracle.Length) Array.Resize(ref oracle, offset + count);
                patch.CopyTo(oracle, offset);
            }
            using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Assert.Equal(oracle.LongLength, RandomAccess.GetLength(read));
            byte[] actual = new byte[oracle.Length];
            for (int at = 0; at < actual.Length;)
            {
                int got = RandomAccess.Read(read, actual.AsSpan(at), at);
                Assert.InRange(got, 1, actual.Length - at);
                at += got;
            }
            Assert.Equal(oracle, actual);
            Console.WriteLine($"V8_RISK_RANDOM_NATIVE ID=R-{id:D3} ITERATION={iteration} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
        }
    }
    private static void ExerciseNativeTruncateRisks(string mount, int iteration)
    {
        const int page = 1048576;
        foreach (int id in new[] { 30, 31, 32, 33, 34 })
        {
            string path = Path.Combine(mount, $"risk-random-{id:D3}.bin");
            int initialLength = id == 30 ? page - 1 : 2 * page;
            byte[] oracle = new byte[initialLength];
            for (int n = 0; n < oracle.Length; n++)
                oracle[n] = unchecked((byte)(n * 37 + (n >> 11) * 19 + id * 13 + 7));
            if (iteration >= 1) oracle[12345] ^= 0xff;
            if (iteration == 0)
            {
                using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle, 0);
                RandomAccess.FlushToDisk(write);
            }
            else if (iteration == 1)
            {
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle.AsSpan(12345, 1), 12345);
                RandomAccess.FlushToDisk(write);
            }
            else
            {
                int length = id switch { 30 => page + 1, 31 => page - 1, 32 => page,
                    33 => 2 * page + 1, 34 => 0, _ => throw new InvalidOperationException() };
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                if (id == 33)
                {
                    RandomAccess.SetLength(write, 1);
                    Assert.Equal(1L, RandomAccess.GetLength(write));
                    Array.Resize(ref oracle, 1);
                }
                RandomAccess.SetLength(write, length);
                Assert.Equal((long)length, RandomAccess.GetLength(write));
                RandomAccess.FlushToDisk(write);
                Array.Resize(ref oracle, length);
            }
            using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Assert.Equal(oracle.LongLength, RandomAccess.GetLength(read));
            byte[] actual = new byte[oracle.Length];
            for (int at = 0; at < actual.Length;)
            {
                int got = RandomAccess.Read(read, actual.AsSpan(at), at);
                Assert.InRange(got, 1, actual.Length - at);
                at += got;
            }
            Assert.Equal(oracle, actual);
            byte[] eof = [0x5a, 0x5b];
            Assert.Equal(0, RandomAccess.Read(read, eof, actual.LongLength));
            Console.WriteLine($"V8_RISK_RANDOM_NATIVE ID=R-{id:D3} ITERATION={iteration} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
        }
    }


    private static void ExerciseNativeNoopOverflowRisks(string mount, int iteration)
    {
        const int page = 1048576;
        foreach (int id in new[] { 38, 40 })
        {
            string path = Path.Combine(mount, $"risk-random-{id:D3}.bin");
            byte[] oracle = new byte[2 * page + 1];
            for (int i = 0; i < oracle.Length; i++)
                oracle[i] = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
            if (iteration >= 1) oracle[12345] ^= 0xff;
            if (iteration == 0)
            {
                using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle, 0);
                RandomAccess.FlushToDisk(write);
            }
            else if (iteration == 1)
            {
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                RandomAccess.Write(write, oracle.AsSpan(12345, 1), 12345);
                RandomAccess.FlushToDisk(write);
            }
            else
            {
                using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                if (id == 38)
                    RandomAccess.Write(write, oracle.AsSpan(page, page), page);
                else
                {
                    var error = Record.Exception(() => RandomAccess.Write(write,
                        new byte[] { 0x5a, 0xa5, 0xc3 }, long.MaxValue - 1));
                    Assert.True(error is IOException or ArgumentOutOfRangeException,
                        $"Expected bounded native overflow rejection, got {error?.GetType().Name ?? "success"}");
                    Assert.Equal(oracle.LongLength, RandomAccess.GetLength(write));
                    Console.WriteLine("V8_RISK_NATIVE_OFFSET_OVERFLOW_REJECTED LENGTH_UNCHANGED");
                }
                RandomAccess.FlushToDisk(write);
            }
            using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Assert.Equal(oracle.LongLength, RandomAccess.GetLength(read));
            byte[] actual = new byte[oracle.Length];
            for (int at = 0; at < actual.Length;)
            {
                int got = RandomAccess.Read(read, actual.AsSpan(at), at);
                Assert.InRange(got, 1, actual.Length - at);
                at += got;
            }
            Assert.Equal(oracle, actual);
            Console.WriteLine($"V8_RISK_RANDOM_NATIVE ID=R-{id:D3} ITERATION={iteration} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
        }
    }

    private static void ExerciseNativeHandleRisks(string mount, int iteration)
    {
        const int page = 1048576;
        foreach (int id in new[] { 28, 35, 36, 37 })
        {
            string path = Path.Combine(mount, $"risk-random-{id:D3}.bin");
            if (id == 28)
            {
                byte[] append = Enumerable.Range(0, page + 1)
                    .Select(i => unchecked((byte)(i * 17 + (i >> 10) * 7 + 19))).ToArray();
                if (iteration == 0)
                {
                    using var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
                    RandomAccess.FlushToDisk(write);
                    Assert.Equal(0L, RandomAccess.GetLength(write));
                    VerifyHandleRisk(path, id, 0, []);
                    RandomAccess.Write(write, append, 0);
                    RandomAccess.FlushToDisk(write);
                    VerifyHandleRisk(path, id, 1, append);
                    Console.WriteLine("V8_RISK_HANDLE_EMPTY_APPEND_SAME_HANDLE");
                }
                else if (iteration == 1)
                {
                    VerifyHandleRisk(path, id, 1, append);
                    using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    RandomAccess.Write(write, new byte[] { 0x6b }, append.Length);
                    RandomAccess.FlushToDisk(write);
                }
                else
                {
                    Array.Resize(ref append, append.Length + 1);
                    append[^1] = 0x6b;
                    VerifyHandleRisk(path, id, 2, append);
                }
                continue;
            }

            byte[] expected = new byte[2 * page + 1];
            for (int i = 0; i < expected.Length; i++)
                expected[i] = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
            if (iteration == 0)
            {
                using (var write = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    RandomAccess.Write(write, expected, 0);
                    RandomAccess.FlushToDisk(write);
                }
            }
            else if (iteration == 1)
            {
                expected[12345] ^= 0xff;
                using (var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    RandomAccess.Write(write, expected.AsSpan(12345, 1), 12345);
                    RandomAccess.FlushToDisk(write);
                    if (id == 35)
                    {
                        VerifyHandleRisk(path, id, 1, expected);
                        expected[page + 77] ^= 0xff;
                        RandomAccess.Write(write, expected.AsSpan(page + 77, 1), page + 77);
                        RandomAccess.FlushToDisk(write);
                        VerifyHandleRisk(path, id, 2, expected);
                        Console.WriteLine("V8_RISK_HANDLE_TWO_FSYNC_SAME_HANDLE");
                    }
                }
                if (id == 35) continue;
            }
            else
            {
                expected[12345] ^= 0xff;
                expected[page + 77] ^= 0xff;
                if (id != 35)
                {
                    using var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                    RandomAccess.Write(write, expected.AsSpan(page + 77, 1), page + 77);
                    if (id == 37)
                    {
                        // A different reader must not observe an unconfirmed edit.
                        Assert.ThrowsAny<IOException>(() =>
                        {
                            using var before = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        });
                        Console.WriteLine("V8_RISK_HANDLE_DIRTY_PEER_DENIED");
                        RandomAccess.FlushToDisk(write);
                        VerifyHandleRisk(path, id, 2, expected);
                        Assert.ThrowsAny<IOException>(() =>
                        {
                            using var second = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                        });
                        Console.WriteLine("V8_RISK_HANDLE_FLUSH_PEER_READ_BEFORE_CLOSE SECOND_WRITER_DENIED");
                    }
                    // R036 intentionally does not flush: only close releases the writer.
                }
                if (id == 36) Console.WriteLine("V8_RISK_HANDLE_CLOSE_ONLY_REOPEN");
            }
            VerifyHandleRisk(path, id, iteration, expected);
        }
    }

    private static void ExerciseNativeOpenMoveRisks(string mount, int iteration)
    {
        const int page = 1048576;
        foreach (int id in new[] { 41, 42 })
        {
            string original = Path.Combine(mount, $"risk-random-{id:D3}.bin");
            string path = original;
            byte[] expected = new byte[2 * page + 1];
            for (int i = 0; i < expected.Length; i++)
                expected[i] = unchecked((byte)(i * 37 + (i >> 11) * 19 + id * 13 + 7));
            if (iteration == 0)
            {
                using var writer = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                RandomAccess.Write(writer, expected, 0);
                RandomAccess.FlushToDisk(writer);
            }
            else if (iteration == 1)
            {
                expected[12345] ^= 0xff;
                using var writer = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                RandomAccess.Write(writer, expected.AsSpan(12345, 1), 12345);
                RandomAccess.FlushToDisk(writer);
            }
            else
            {
                expected[12345] ^= 0xff;
                expected[page + 77] ^= 0xff;
                using var writer = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                RandomAccess.Write(writer, expected.AsSpan(page + 77, 1), page + 77);
                if (id == 41)
                {
                    path = Path.Combine(mount, "risk-random-041-moved.bin");
                    File.Move(original, path);
                    Assert.False(File.Exists(original));
                    Assert.True(File.Exists(path));
                    RandomAccess.FlushToDisk(writer);
                    Assert.Equal(expected.LongLength, RandomAccess.GetLength(writer));
                    Console.WriteLine("V8_RISK_OPEN_WRITER_RENAME_DIRTY_FLUSH_NEW_NAME_ONLY");
                }
                else
                {
                    // Until a verified unlink-on-open protocol exists, reject
                    // rather than permitting a stale handle to resurrect a path.
                    Assert.ThrowsAny<IOException>(() => File.Delete(path));
                    Assert.True(File.Exists(path));
                    Assert.Empty(Directory.EnumerateFileSystemEntries(mount, ".fuse_hidden*"));
                    RandomAccess.FlushToDisk(writer);
                    Assert.Equal(expected.LongLength, RandomAccess.GetLength(writer));
                    Console.WriteLine("V8_RISK_OPEN_WRITER_UNLINK_DENIED_ORIGINAL_PRESERVED NO_HIDDEN_NAME");
                }
            }
            VerifyHandleRisk(path, id, iteration, expected);
        }
    }

    private static void VerifyHandleRisk(string path, int id, int iteration, byte[] expected)
    {
        using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        Assert.Equal(expected.LongLength, RandomAccess.GetLength(read));
        byte[] actual = new byte[expected.Length];
        for (int at = 0; at < actual.Length;)
        {
            int got = RandomAccess.Read(read, actual.AsSpan(at), at);
            Assert.InRange(got, 1, actual.Length - at);
            at += got;
        }
        Assert.Equal(expected, actual);
        Console.WriteLine($"V8_RISK_RANDOM_NATIVE ID=R-{id:D3} ITERATION={iteration} BYTES={actual.Length} SHA={Convert.ToHexString(SHA256.HashData(actual))}");
    }
}
