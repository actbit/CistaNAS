using System.Security.Cryptography;
using Xunit;

namespace CistaNAS.Tests;

public sealed partial class V8NamedSequentialOwnerReopenHttpsTests
{
    // Only invoked from the explicit disposable native GUI risk profile.
    private static void ExerciseNativeRandomRisks(string mount, int iteration)
    {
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
}
