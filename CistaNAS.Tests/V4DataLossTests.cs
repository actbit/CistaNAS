using System.Security.Cryptography;
using CistaNAS.Shared.Crypto.V4;
using CistaNAS.Tests.Helpers;
using CistaNAS.Web.Configuration;
using CistaNAS.Web.Crypto.V4;
using CistaNAS.Web.Storage;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace CistaNAS.Tests;

/// <summary>
/// v4 の保存チャンク欠損・途中切断・二重暗号文改ざんを、ゼロ埋めや部分成功として扱わないことを確認する。
/// </summary>
public sealed class V4DataLossTests
{
    [Fact]
    public async Task AtomicChunkWriteFailure_PreservesPreviouslyCommittedObject()
    {
        string root = Path.Combine(Path.GetTempPath(), "cista-v4-atomic-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        byte[] previous = RandomNumberGenerator.GetBytes(128 * 1024);
        byte[] replacement = RandomNumberGenerator.GetBytes(128 * 1024);
        try
        {
            var storage = new LocalStorageProvider(root);
            var chunks = new S3ChunkStore(storage);
            await chunks.WriteChunkAsync("volume", "file/v4/current", 0,
                new MemoryStream(previous, writable: false));

            await Assert.ThrowsAsync<IOException>(() => chunks.WriteChunkAsync(
                "volume", "file/v4/current", 0,
                new ThrowingReadStream(replacement)));

            byte[]? actual = await chunks.ReadChunkAsync("volume", "file/v4/current", 0);
            Assert.NotNull(actual);
            Assert.Equal(previous, actual);
            CryptographicOperations.ZeroMemory(actual);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(previous);
            CryptographicOperations.ZeroMemory(replacement);
            TryDelete(root);
        }
    }

    [Fact]
    public async Task MissingStoredChunk_IsReportedWithoutSynthesizingPlaintext()
    {
        await using V4Fixture fixture = await V4Fixture.CreateAsync();
        byte[] plaintext = RandomNumberGenerator.GetBytes(fixture.Context.PayloadLength);
        string storageObjectId = await fixture.CommitChunkAsync(plaintext);

        byte[] innerBytes = await fixture.Crypto.DownloadInnerChunkAsync(
            fixture.UserId, fixture.VolumeId, fixture.FileId, fixture.SessionId, 0);
        V4InnerChunkEnvelope inner = OuterChunkCrypto.ParseInner(innerBytes);
        try
        {
            Assert.Equal(plaintext,
                OuterChunkCrypto.DecryptClient(inner, fixture.ClientFileDek, fixture.Context));
        }
        finally
        {
            OuterChunkCrypto.Clear(inner);
            CryptographicOperations.ZeroMemory(innerBytes);
            CryptographicOperations.ZeroMemory(plaintext);
        }

        await fixture.Chunks.DeleteChunksAsync(fixture.StorageVolumeName, storageObjectId);

        await Assert.ThrowsAsync<FileNotFoundException>(() => fixture.Crypto.DownloadInnerChunkAsync(
            fixture.UserId, fixture.VolumeId, fixture.FileId, fixture.SessionId, 0));
    }

    [Fact]
    public async Task TruncatedOuterChunk_IsRejectedBeforeReturningInnerEnvelope()
    {
        await using V4Fixture fixture = await V4Fixture.CreateAsync();
        byte[] plaintext = RandomNumberGenerator.GetBytes(fixture.Context.PayloadLength);
        string storageObjectId = await fixture.CommitChunkAsync(plaintext);
        byte[] outer = await fixture.ReadCommittedChunkAsync(storageObjectId);
        Array.Resize(ref outer, outer.Length - 1);
        await fixture.Chunks.WriteChunkAsync(
            fixture.StorageVolumeName, storageObjectId, 0,
            new MemoryStream(outer));

        await Assert.ThrowsAsync<InvalidDataException>(() => fixture.Crypto.DownloadInnerChunkAsync(
            fixture.UserId, fixture.VolumeId, fixture.FileId, fixture.SessionId, 0));
        CryptographicOperations.ZeroMemory(plaintext);
    }

    [Fact]
    public async Task OuterTagTampering_IsRejectedWithoutReturningInnerEnvelope()
    {
        await using V4Fixture fixture = await V4Fixture.CreateAsync();
        byte[] plaintext = RandomNumberGenerator.GetBytes(fixture.Context.PayloadLength);
        string storageObjectId = await fixture.CommitChunkAsync(plaintext);
        byte[] outer = await fixture.ReadCommittedChunkAsync(storageObjectId);
        outer[^1] ^= 0x01;
        await fixture.Chunks.WriteChunkAsync(
            fixture.StorageVolumeName, storageObjectId, 0,
            new MemoryStream(outer));

        await Assert.ThrowsAsync<InvalidDataException>(() => fixture.Crypto.DownloadInnerChunkAsync(
            fixture.UserId, fixture.VolumeId, fixture.FileId, fixture.SessionId, 0));
        CryptographicOperations.ZeroMemory(plaintext);
    }

    [Fact]
    public void InnerTagTampering_IsRejectedByTheClientLayer()
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = "client-side integrity"u8.ToArray();
        var context = new V4ChunkContext(
            "instance", "volume", "file", "data.bin", plaintext.Length,
            0, 1, 1, 1, 1, plaintext.Length);
        byte[] innerBytes = OuterChunkCrypto.EncryptInner(context, clientKey, plaintext);
        try
        {
            V4InnerChunkEnvelope inner = OuterChunkCrypto.ParseInner(innerBytes);
            try
            {
                inner.Ciphertext[0] ^= 0x01;
                Assert.ThrowsAny<CryptographicException>(() =>
                    OuterChunkCrypto.DecryptClient(inner, clientKey, context));
            }
            finally
            {
                OuterChunkCrypto.Clear(inner);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(innerBytes);
        }
    }

    [Fact]
    public void WrongPayloadLength_IsRejectedBeforeEncryption()
    {
        byte[] clientKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
        byte[] plaintext = RandomNumberGenerator.GetBytes(31);
        var context = new V4ChunkContext(
            "instance", "volume", "file", "data.bin", 32,
            0, 1, 1, 1, 1, 32);
        try
        {
            Assert.Throws<ArgumentException>(() =>
                OuterChunkCrypto.EncryptInner(context, clientKey, plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private sealed class V4Fixture : IAsyncDisposable
    {
        private readonly ServiceProvider _services;
        private readonly string _root;

        public string UserId { get; } = "user-v4-loss";
        public string VolumeId { get; }
        public string FileId { get; }
        public string SessionId { get; } = "session-v4-loss";
        public string StorageVolumeName => "v4-" + Convert.ToHexString(
            SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(VolumeId)));
        public byte[] ClientFileDek { get; }
        public V4ChunkContext Context { get; }
        public InMemoryChunkStore Chunks { get; }
        public V4CryptoService Crypto { get; }
        public V4KeyStore KeyStore { get; }
        private V4ServerUnlockService Unlock { get; }
        private byte[] ClientUnlockKey { get; }
        private byte[] ServerUnlockKey { get; }
        private byte[] ServerUserSecret { get; }
        private byte[] ServerVolumeKey { get; }
        private byte[] E2eeVolumeKey { get; }

        private V4Fixture(
            ServiceProvider services, string root, string volumeId, string fileId,
            V4CryptoService crypto,
            V4ServerUnlockService unlock, V4KeyStore keyStore, InMemoryChunkStore chunks,
            byte[] clientUnlockKey, byte[] serverUnlockKey, byte[] serverUserSecret,
            byte[] serverVolumeKey, byte[] e2eeVolumeKey, byte[] clientFileDek,
            V4ChunkContext context)
        {
            _services = services;
            _root = root;
            VolumeId = volumeId;
            FileId = fileId;
            Crypto = crypto;
            KeyStore = keyStore;
            Unlock = unlock;
            Chunks = chunks;
            ClientUnlockKey = clientUnlockKey;
            ServerUnlockKey = serverUnlockKey;
            ServerUserSecret = serverUserSecret;
            ServerVolumeKey = serverVolumeKey;
            E2eeVolumeKey = e2eeVolumeKey;
            ClientFileDek = clientFileDek;
            Context = context;
        }

        public static async Task<V4Fixture> CreateAsync()
        {
            string root = Path.Combine(Path.GetTempPath(), "cista-v4-loss-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            var services = new ServiceCollection();
            services.AddOptions<CistaNasOptions>().Configure(options =>
            {
                options.DataRoot = root;
                options.V4 = new V4Options
                {
                    Enabled = true,
                    InstanceId = "instance-v4-loss",
                    CamelliaCcmValidated = true,
                    HybridKemValidated = false,
                };
            });
            services.AddDataProtection().PersistKeysToFileSystem(
                new DirectoryInfo(Path.Combine(root, "dp")));
            ServiceProvider serviceProvider = services.BuildServiceProvider();
            try
            {
                IOptions<CistaNasOptions> options = serviceProvider.GetRequiredService<IOptions<CistaNasOptions>>();
                IOptionsMonitor<CistaNasOptions> monitor = serviceProvider.GetRequiredService<IOptionsMonitor<CistaNasOptions>>();
                var storage = new LocalStorageProvider(root);
                var keyStore = new V4KeyStore(
                    storage, serviceProvider.GetRequiredService<IDataProtectionProvider>(), options);
                var unlock = new V4ServerUnlockService(keyStore, monitor);
                var chunks = new InMemoryChunkStore();
                var suites = new CryptoSuiteRegistry(camelliaCcmValidated: true, hybridKemValidated: false);
                var crypto = new V4CryptoService(
                    null!, null!, keyStore, unlock, suites, monitor, chunks);

                byte[] clientUnlockKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
                byte[] serverUnlockKey = RandomNumberGenerator.GetBytes(V4Constants.KeySize);
                byte[] serverUserSecret = ServerKeyEnvelope.GenerateServerUserSecret();
                byte[] serverVolumeKey = ServerKeyEnvelope.GenerateServerVolumeKey();
                byte[] e2eeVolumeKey = ClientKeyEnvelope.GenerateE2eeVolumeKey();
                byte[] clientFileDek = ClientKeyEnvelope.GenerateClientFileDek();
                string instanceId = options.Value.V4.InstanceId;
                string volumeId = Guid.NewGuid().ToString("N");
                string fileId = Guid.NewGuid().ToString("N");
                var context = new V4ChunkContext(
                    instanceId, volumeId, fileId, "data.bin", 22,
                    0, 1, 1, 1, 1, 22);
                var user = new V4UserCryptoRecord
                {
                    InstanceId = instanceId,
                    UserId = "user-v4-loss",
                    PasswordSalt = RandomNumberGenerator.GetBytes(V4Constants.PasswordSaltSize),
                    AuthenticationVerifier = "v4-test-verifier",
                    ServerUserSecretReference = "v4-test-secret",
                    MemoryCostKiB = 8192,
                    TimeCost = 1,
                    Parallelism = 1,
                };
                await keyStore.SaveUserAsync(user, serverUserSecret);
                var volume = new V4VolumeCryptoRecord
                {
                    InstanceId = instanceId,
                    VolumeId = volumeId,
                    OwnerUserId = user.UserId,
                    UserWrappedE2eeKeys = new(StringComparer.Ordinal)
                    {
                        [user.UserId] = ClientKeyEnvelope.WrapE2eeVolumeKey(
                            clientUnlockKey, e2eeVolumeKey, instanceId, user.UserId, volumeId, 1),
                    },
                    UserWrappedServerKeys = new(StringComparer.Ordinal)
                    {
                        [user.UserId] = ServerKeyEnvelope.WrapServerVolumeKey(
                            serverVolumeKey, serverUnlockKey, serverUserSecret,
                            instanceId, user.UserId, volumeId, 1),
                    },
                };
                await keyStore.SaveVolumeAsync(volume);
                var file = new V4FileCryptoRecord
                {
                    InstanceId = instanceId,
                    VolumeId = volumeId,
                    FileId = fileId,
                    FileName = "data.bin",
                    FileLength = 22,
                    ChunkCount = 1,
                    WrappedClientFileDEK = ClientKeyEnvelope.WrapClientFileDek(
                        e2eeVolumeKey, clientFileDek, instanceId, user.UserId,
                        volumeId, fileId, 1, 1),
                };
                await keyStore.SaveFileAsync(file);
                await unlock.UnlockAsync(
                    "session-v4-loss", user.UserId, volumeId, serverUnlockKey.ToArray());

                return new V4Fixture(serviceProvider, root, volumeId, fileId, crypto, unlock, keyStore, chunks,
                    clientUnlockKey, serverUnlockKey, serverUserSecret, serverVolumeKey,
                    e2eeVolumeKey, clientFileDek, context);
            }
            catch
            {
                serviceProvider.Dispose();
                TryDelete(root);
                throw;
            }
        }

        public async Task<string> CommitChunkAsync(ReadOnlyMemory<byte> plaintext)
        {
            if (plaintext.Length != Context.PayloadLength)
                throw new ArgumentException("fixture plaintext length mismatch", nameof(plaintext));
            byte[] inner = OuterChunkCrypto.EncryptInner(Context, ClientFileDek, plaintext.Span);
            try
            {
                await Crypto.UploadInnerChunkAsync(
                    UserId, VolumeId, FileId, SessionId, 0,
                    new MemoryStream(inner, writable: false), inner.Length);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(inner);
            }

            V4FileCryptoRecord file = await KeyStore.LoadFileAsync(VolumeId, FileId)
                ?? throw new InvalidDataException("fixture file record disappeared");
            return file.ChunkManifest[0].StorageObjectId;
        }

        public async Task<byte[]> ReadCommittedChunkAsync(string storageObjectId)
            => await Chunks.ReadChunkAsync(StorageVolumeName, storageObjectId, 0)
                ?? throw new InvalidDataException("fixture chunk disappeared");

        public ValueTask DisposeAsync()
        {
            Unlock.Dispose();
            _services.Dispose();
            CryptographicOperations.ZeroMemory(ClientUnlockKey);
            CryptographicOperations.ZeroMemory(ServerUnlockKey);
            CryptographicOperations.ZeroMemory(ServerUserSecret);
            CryptographicOperations.ZeroMemory(ServerVolumeKey);
            CryptographicOperations.ZeroMemory(E2eeVolumeKey);
            CryptographicOperations.ZeroMemory(ClientFileDek);
            TryDelete(_root);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ThrowingReadStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data, writable: false);
        private int _readCount;

        public override bool CanRead => true;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;
        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Interlocked.Increment(ref _readCount) > 1)
                throw new IOException("simulated interrupted read");
            return _inner.Read(buffer, offset, count);
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _readCount) > 1)
                return ValueTask.FromException<int>(new IOException("simulated interrupted read"));
            return _inner.ReadAsync(buffer, cancellationToken);
        }

        public override Task<int> ReadAsync(
            byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _readCount) > 1)
                return Task.FromException<int>(new IOException("simulated interrupted read"));
            return _inner.ReadAsync(buffer, offset, count, cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        }
        catch
        {
            // テスト後の一時ファイル削除失敗は暗号検証結果を隠さない。
        }
    }
}
