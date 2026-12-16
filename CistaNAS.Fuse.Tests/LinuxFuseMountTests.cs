using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Fuse;
using CistaNAS.FileSystem.Smb;
using CistaNAS.Shared.Crypto;

namespace CistaNAS.Fuse.Tests;

public sealed class LinuxFuseMountTests
{
    [Theory]
    [InlineData("http://nas.example")]
    [InlineData("https://user:password@nas.example")]
    [InlineData("https://nas.example/subpath")]
    [InlineData("https://nas.example/?token=test")]
    [InlineData("https://nas.example/#fragment")]
    public void RejectsInsecureOrAmbiguousServerUrls(string server)
        => Assert.Throws<ArgumentException>(() => MountArguments.Parse([server, "user", "volume", "."]));

    [Fact]
    public void RequiresEmptyRealDirectory()
    {
        var temp = Directory.CreateTempSubdirectory("cistanas-fuse-");
        try
        {
            var real = temp.CreateSubdirectory("real");
            Assert.Equal(real.FullName, MountArguments.Parse(["https://nas.example", "user", "volume", real.FullName]).MountPoint);
            if (OperatingSystem.IsLinux())
            {
                string symlink = Path.Combine(temp.FullName, "link");
                Directory.CreateSymbolicLink(symlink, real.FullName);
                Assert.Throws<ArgumentException>(() => MountArguments.Parse(["https://nas.example", "user", "volume", symlink + "/"]));
            }

            File.WriteAllText(Path.Combine(real.FullName, "existing"), "untouched");
            Assert.Throws<ArgumentException>(() => MountArguments.Parse(["http://127.0.0.1:5000", "user", "volume", real.FullName]));
        }
        finally { temp.Delete(recursive: true); }
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public async Task ReadOnlyAdapterNeverOpensWithMutationFlags(bool write, bool create, bool truncate)
    {
        if (!OperatingSystem.IsLinux()) return;
        using var fixture = new Fixture();
        await using var adapter = fixture.CreateAdapter("/");
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            adapter.OpenAsync(Fixture.Name, write, create, truncate));
        Assert.Equal(0, fixture.RequestCount);
    }

    [Fact]
    public async Task OldVersionRemainsVisibleUntilItsLastOpenHandleCloses()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var fixture = new Fixture();
        await using var adapter = fixture.CreateAdapter("/");
        ulong first = await adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false);
        ulong last = await adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false);
        try
        {
            fixture.ReplaceCatalogFile();
            fixture.ReleaseChunk.TrySetResult();
            await adapter.ReleaseAsync(first);
            int requests = fixture.RequestCount;
            Assert.Equal(Fixture.Payload.Length, (await adapter.GetAttrAsync(Fixture.Name)).Length);
            Assert.Equal(Fixture.Payload.Length, adapter.GetOpenFileAttr(last).Length);
            Assert.Equal(requests, fixture.RequestCount);
            await Assert.ThrowsAsync<E2eeConflictException>(() =>
                adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false));

            var bytes = new byte[Fixture.Payload.Length];
            Assert.Equal(bytes.Length, await adapter.ReadAsync(last, bytes, 0));
            Assert.Equal(Fixture.Payload, bytes);
        }
        finally
        {
            await adapter.ReleaseAsync(first);
            await adapter.ReleaseAsync(last);
        }
        Assert.Equal(Fixture.ReplacementPayload.Length, (await adapter.GetAttrAsync(Fixture.Name)).Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteOrDirectoryReplacementUsesTheSameViewForEveryOperation(bool directoryReplacement)
    {
        if (!OperatingSystem.IsLinux()) return;
        using var fixture = new Fixture();
        await using var adapter = fixture.CreateAdapter("/");
        ulong handle = await adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false);
        try
        {
            fixture.RemoveCatalogFile(directoryReplacement);
            var entry = Assert.Single(await adapter.ReadDirAsync("/"));
            Assert.Equal(Fixture.Name, entry.Name);
            Assert.False(entry.IsDirectory);
            Assert.Equal(Fixture.Payload.Length, entry.Length);
            Assert.False((await adapter.GetAttrAsync(Fixture.Name)).IsDirectory);
            await Assert.ThrowsAsync<E2eeConflictException>(() =>
                adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false));
        }
        finally { await adapter.ReleaseAsync(handle); }

        var listed = await adapter.ReadDirAsync("/");
        if (directoryReplacement)
        {
            Assert.True(Assert.Single(listed).IsDirectory);
            Assert.True((await adapter.GetAttrAsync(Fixture.Name)).IsDirectory);
        }
        else
        {
            Assert.Empty(listed);
            await Assert.ThrowsAsync<FileNotFoundException>(() => adapter.GetAttrAsync(Fixture.Name));
        }
    }

    [KernelFuseFact]
    [Trait("Category", "RequiresKernelFuse")]
    public async Task NativeMountShowsPinnedFilesUntilCloseEvenAfterDeleteOrDirectoryReplacement()
    {
        foreach (bool directoryReplacement in new[] { false, true })
        {
            await RunMountedAsync(async (fixture, mountPoint) =>
            {
                string file = Path.Combine(mountPoint.FullName, Fixture.Name);
                using (var opened = File.OpenRead(file))
                {
                    fixture.RemoveCatalogFile(directoryReplacement);
                    Assert.Equal([Fixture.Name], Directory.GetFiles(mountPoint.FullName).Select(Path.GetFileName));
                    Assert.Empty(Directory.GetDirectories(mountPoint.FullName));
                    Assert.Equal(Fixture.Payload.Length, new FileInfo(file).Length);
                    Assert.Equal(Fixture.Payload.Length, opened.Length);
                    Assert.Throws<IOException>(() => { using var conflicting = File.OpenRead(file); });
                }

                // Release is asynchronous and name/type changes require a new kernel lookup.
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                while (File.Exists(file) || (directoryReplacement && !Directory.Exists(file)))
                    await Task.Delay(20, deadline.Token);
                Assert.Empty(Directory.GetFiles(mountPoint.FullName));
                Assert.Equal(directoryReplacement ? 1 : 0, Directory.GetDirectories(mountPoint.FullName).Length);
            });
        }
    }

    [KernelFuseFact]
    [Trait("Category", "RequiresKernelFuse")]
    public Task NativeMountListsAndReadsEncryptedFileAndRejectsWrites()
        => RunMountedAsync(async (fixture, mountPoint) =>
        {
            Assert.Equal([Fixture.Name], Directory.GetFiles(mountPoint.FullName).Select(Path.GetFileName));
            string file = Path.Combine(mountPoint.FullName, Fixture.Name);
            // Hold a chunk response open: listing the directory must finish before it is released.
            var delayedRead = File.ReadAllBytesAsync(file);
            try
            {
                await fixture.FirstChunkRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var names = await Task.Run(() => Directory.GetFiles(mountPoint.FullName))
                    .WaitAsync(TimeSpan.FromSeconds(4));
                Assert.Equal([Fixture.Name], names.Select(Path.GetFileName));
                Assert.False(delayedRead.IsCompleted);
            }
            finally
            {
                fixture.ReleaseChunk.TrySetResult();
                Assert.Equal(Fixture.Payload, await delayedRead.WaitAsync(TimeSpan.FromSeconds(5)));
            }
            using (var opened = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1))
            {
                Assert.Equal(2L, opened.Seek(2, SeekOrigin.Begin));
                Assert.Equal(Fixture.Payload[2], opened.ReadByte());
            }
            using (var mapped = MemoryMappedFile.CreateFromFile(file, FileMode.Open, null, 0, MemoryMappedFileAccess.Read))
            using (var view = mapped.CreateViewAccessor(0, Fixture.Payload.Length, MemoryMappedFileAccess.Read))
            {
                var bytes = new byte[Fixture.Payload.Length];
                Assert.Equal(bytes.Length, view.ReadArray(0, bytes, 0, bytes.Length));
                Assert.Equal(Fixture.Payload, bytes);
            }
            using (var opened = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1))
            {
                fixture.ReplaceCatalogFile();
                Assert.Equal(Fixture.Payload.Length, new FileInfo(file).Length);
                Assert.Equal(Fixture.Payload.Length, opened.Length);
                var oldBytes = new byte[Fixture.Payload.Length];
                opened.ReadExactly(oldBytes);
                Assert.Equal(Fixture.Payload, oldBytes);
                Assert.Throws<IOException>(() =>
                {
                    using var competingVersion = File.OpenRead(file);
                });
            }

            // Linux can deliver FUSE_RELEASE after the close call has returned.
            using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                while (new FileInfo(file).Length != Fixture.ReplacementPayload.Length)
                    await Task.Delay(20, deadline.Token);
            }
            Assert.Equal(Fixture.ReplacementPayload, await File.ReadAllBytesAsync(file));
            Assert.False(File.Exists(Path.Combine(mountPoint.FullName, "missing.txt")));
            var error = await Record.ExceptionAsync(() => File.WriteAllTextAsync(Path.Combine(mountPoint.FullName, "new.txt"), "no"));
            Assert.True(error is IOException or UnauthorizedAccessException, $"Write error: {error}");
            fixture.RejectSession();
            Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFiles(mountPoint.FullName));
            Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFiles(mountPoint.FullName));
            Assert.Equal([MountAuthorizationHandler.SessionRejected], fixture.Diagnostics);

        });

    [KernelSmb3Fact]
    [Trait("Category", "RequiresIsolatedSamba")]
    public Task NativeSmb3ReadsThePrivateFuseShareAndRejectsWeakerClients()
        => RunMountedAsync((fixture, mountPoint) => RunWithSambaAsync(mountPoint, readOnly: true, async client =>
        {
            fixture.ReleaseChunk.TrySetResult();
            string state = mountPoint.Parent!.FullName;
            var protectedRead = await client("encrypt", "SMB3_11", "SMB3_11",
                $"get \"{Fixture.Name}\" {state}/download", false);
            Assert.True(protectedRead.Code == 0, protectedRead.Output);
            Assert.Equal(SHA256.HashData(Fixture.Payload),
                SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(state, "download"))));
            Assert.True(fixture.FirstChunkRequested.Task.IsCompletedSuccessfully);
            var write = await client("encrypt", "SMB3_11", "SMB3_11",
                $"put {state}/download forbidden.bin", false);
            Assert.False(File.Exists(Path.Combine(mountPoint.FullName, "forbidden.bin")));
            Assert.Matches("(?i)NT_STATUS_(ACCESS_DENIED|MEDIA_WRITE_PROTECTED)", write.Output);

            var smb2 = await client("sign", "SMB2_10", "SMB2_10", "ls", false);
            Assert.NotEqual(0, smb2.Code);
            Assert.Matches(@"(?i)protocol negotiation[^\r\n]*failed", smb2.Output);
            // Require signing here to isolate the encryption rejection.
            var clear = await client("no-encryption", "SMB3_11", "SMB3_11", "ls", false);
            Assert.True(clear.Code != 0, "A client with encryption explicitly disabled reached the share.\n" + clear.Output);
            var wrongPassword = await client("encrypt", "SMB3_11", "SMB3_11", "ls", true);
            Assert.NotEqual(0, wrongPassword.Code);
        }), sambaFixture: true);

    internal delegate Task<(int Code, string Output)> SmbClient(
        string protection, string min, string max, string command, bool wrongPassword);

    internal static async Task RunWithSambaAsync(DirectoryInfo mountPoint, bool readOnly, Func<SmbClient, Task> test)
    {
            // The workflow enters a private network namespace with only lo.
            // Use a disposable synthetic SMB password, not the app or E2EE password.
            string state = mountPoint.Parent!.FullName;
            Assert.StartsWith("/dev/shm/", state, StringComparison.Ordinal);
            const int port = 1445;
            string user = Environment.UserName;
            foreach (string directory in new[] { "private", "state", "cache", "lock", "run" })
                Directory.CreateDirectory(Path.Combine(state, directory));
            string config = Path.Combine(state, "smb.conf");
            var session = Guid.NewGuid();
            string share = Smb3SambaProfile.SessionShare(session);
            string body = Smb3SambaProfile.Render(state, user, port, readOnly, session);
            await File.WriteAllTextAsync(config, body);
            var encryption = await RunSambaCommandAsync("testparm",
                ["-s", $"--section-name={share}", "--parameter-name=server smb encrypt", config]);
            Assert.Equal(0, encryption.Code);
            Assert.Contains("required", encryption.Output, StringComparison.OrdinalIgnoreCase);
            var canTraverse = await RunSambaCommandAsync("sudo", ["-n", "stat", "--", mountPoint.FullName]);
            Assert.True(canTraverse.Code == 0, canTraverse.Output);
            string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            var check = await RunSambaCommandAsync("testparm", ["-s", config]);
            Assert.True(check.Code == 0, check.Output);
            var account = await RunSambaCommandAsync("sudo", ["-n", "smbpasswd", "-c", config, "-s", "-a", user],
                stdin: password + "\n" + password + "\n");
            Assert.True(account.Code == 0, account.Output);

            var start = new ProcessStartInfo("sudo")
            {
                UseShellExecute = false, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (var arg in new[] { "-n", "timeout", "--kill-after=3s", readOnly ? "45s" : "180s", "smbd",
                         "--foreground", "--no-process-group", "--debug-stdout", "--debuglevel=2", "--configfile", config })
                start.ArgumentList.Add(arg);
            using var daemon = Process.Start(start) ?? throw new InvalidOperationException("Could not start Samba.");
            var daemonOutput = daemon.StandardOutput.ReadToEndAsync();
            var daemonErrors = daemon.StandardError.ReadToEndAsync();
            try
            {
                using var ready = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                while (true)
                {
                    if (daemon.HasExited)
                        throw new InvalidOperationException($"Samba exited ({daemon.ExitCode}) before listening.\n"
                            + await daemonOutput + await daemonErrors);
                    using var socket = new System.Net.Sockets.TcpClient();
                    try
                    {
                        await socket.ConnectAsync(IPAddress.Loopback, port, ready.Token);
                        break;
                    }
                    catch (System.Net.Sockets.SocketException) { await Task.Delay(50, ready.Token); }
                }
                await test(Client);
            }
            catch (Exception ex)
            {
                // Snapshot failure context before the temporary tree is removed.
                if (!daemon.HasExited)
                {
                    daemon.StandardInput.Close();
                    await daemon.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(readOnly ? 48 : 183));
                }
                throw new InvalidOperationException(ex.Message + "\n" + await daemonOutput + await daemonErrors, ex);
            }
            finally
            {
                if (!daemon.HasExited)
                {
                    // Foreground smbd exits when its stdin closes. The test host's
                    // stdin is already at EOF, so give the child its own pipe and
                    // close it only once all client requests have completed.
                    daemon.StandardInput.Close();
                    await daemon.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(readOnly ? 48 : 183));
                }
                // Samba may create root-owned state. Never traverse the FUSE
                // share while cleaning up its sibling state directories.
                string[] stateDirectories = ["private", "state", "cache", "lock", "run"];
                var cleanup = await RunSambaCommandAsync("sudo", ["-n", "chown", "-hRP", "--", user,
                    .. stateDirectories.Select(directory => Path.Combine(state, directory))]);
                Assert.True(cleanup.Code == 0, cleanup.Output);
            }

            Task<(int Code, string Output)> Client(string protection, string min, string max,
                string command, bool wrongPassword)
            {
                string[] protectionOptions = protection == "no-encryption"
                    ? ["--option=client signing=required", "--option=client smb encrypt=off",
                        "--option=client smb3 encryption algorithms=-AES-128-GCM -AES-128-CCM -AES-256-GCM -AES-256-CCM"]
                    : [$"--client-protection={protection}"];
                return RunSambaCommandAsync("smbclient", [$"//127.0.0.1/{share}", "-p", $"{port}",
                    "-U", user, "--use-kerberos=off", .. protectionOptions,
                    .. (readOnly ? Array.Empty<string>() : new[] { "-t", "90" }),
                    $"--option=client min protocol={min}", $"--option=client max protocol={max}",
                    "-c", command], password: wrongPassword ? password + "wrong" : password, commandTimeoutSeconds: readOnly ? 12 : 105);
            }
    }

    private static async Task<(int Code, string Output)> RunSambaCommandAsync(string name, string[] args,
        string? stdin = null, string? password = null, int commandTimeoutSeconds = 12)
    {
        var start = new ProcessStartInfo(name)
        {
            UseShellExecute = false,
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        if (password is not null) start.Environment["PASSWD"] = password;
        using var command = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {name}.");
        var output = command.StandardOutput.ReadToEndAsync();
        var errors = command.StandardError.ReadToEndAsync();
        if (stdin is not null)
        {
            await command.StandardInput.WriteAsync(stdin);
            command.StandardInput.Close();
        }
        try { await command.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(commandTimeoutSeconds)); }
        catch (TimeoutException)
        {
            if (!command.HasExited) command.Kill(entireProcessTree: true);
            throw;
        }
        return (command.ExitCode, (await output) + (await errors));
    }

    private static async Task RunMountedAsync(Func<Fixture, DirectoryInfo, Task> test, bool sambaFixture = false)
    {
        Assert.True(OperatingSystem.IsLinux() && File.Exists("/dev/fuse"),
            "This native test requires a Linux runner with /dev/fuse.");
        using var fixture = new Fixture();
        var temp = Directory.CreateTempSubdirectory("cistanas-fuse-");
        var mountPoint = temp.CreateSubdirectory(Smb3SambaProfile.MountDirectory);
        await using var adapter = fixture.CreateAdapter(mountPoint.FullName);
        Task mountLoop = Task.Factory.StartNew(() =>
        {
            if (sambaFixture) LinuxE2eeFuseMountHost.RunReadOnlySmbBridgeForeground(adapter);
            else LinuxE2eeFuseMountHost.RunReadOnlyForeground(adapter);
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            while (await RunCommandAsync("mountpoint", "-q", mountPoint.FullName) != 0)
            {
                if (mountLoop.IsCompleted)
                {
                    await mountLoop;
                    throw new InvalidOperationException("FUSE exited before the mount became available.");
                }
                await Task.Delay(50, wait.Token);
            }

            await test(fixture, mountPoint);
            Assert.Equal(0, await RunCommandAsync("fusermount3", "-u", mountPoint.FullName));
            await mountLoop.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Empty(mountPoint.EnumerateFileSystemInfos());
        }
        finally
        {
            if (!mountLoop.IsCompleted)
                await RunCommandAsync("fusermount3", "-uz", mountPoint.FullName);
            // Never recursively delete a directory while it may still be mounted.
            if (await RunCommandAsync("mountpoint", "-q", mountPoint.FullName) == 32)
                temp.Delete(recursive: true);
        }
    }

    internal static async Task<int> RunCommandAsync(string name, params string[] args)
    {
        var start = new ProcessStartInfo(name) { UseShellExecute = false };
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {name}.");
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        return process.ExitCode;
    }

    [Theory]
    [InlineData(0, 3)]
    [InlineData(7, 2)]
    public async Task FirstReadUsesOnlyOneValidationForCommittedGeneration(long generation, int firstCount)
    {
        using var fixture = new Fixture(generation);
        await using var adapter = fixture.CreateAdapter(Path.GetTempPath());
        ulong handle = await adapter.OpenAsync(Fixture.Name, write: false, create: false, truncate: false);
        try
        {
            fixture.ReleaseChunk.TrySetResult();
            byte[] buffer = new byte[2];
            int requests = fixture.RequestCount;
            Assert.Equal(2, await adapter.ReadAsync(handle, buffer, 2));
            Assert.Equal(Fixture.Payload[2..4], buffer);
            Assert.Equal(firstCount, fixture.RequestCount - requests);

            requests = fixture.RequestCount;
            Assert.Equal(2, await adapter.ReadAsync(handle, buffer, 3));
            Assert.Equal(Fixture.Payload[3..5], buffer);
            Assert.Equal(1, fixture.RequestCount - requests);

            fixture.RejectSession();
            requests = fixture.RequestCount;
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => adapter.ReadAsync(handle, buffer, 0));
            Assert.Equal(1, fixture.RequestCount - requests);
        }
        finally { await adapter.ReleaseAsync(handle); }
    }

    private sealed class Fixture : IDisposable
    {
        public const string Name = "写真.txt";
        public static readonly byte[] Payload = [10, 20, 30, 40, 50];
        public static readonly byte[] ReplacementPayload = [11, 21, 31, 41, 51, 61, 71];
        private readonly HttpClient _http;
        private readonly SampleHandler _handler;
        private readonly E2eeFileSystem _fileSystem;
        public List<string> Diagnostics { get; } = [];

        public Fixture(long generation = 0)
        {
            var keys = new E2eeKeyRing(RandomNumberGenerator.GetBytes(E2eeCrypto.MasterKeySize));
            static byte[] Encrypt(E2eeKeyRing keys, byte[] bytes, string id)
            {
                byte[] salt = E2eeCrypto.GenerateFileSalt();
                byte[] key = keys.DeriveFileKey(salt);
                try { return keys.EncryptChunk(bytes, key, id, 0, 0, 0, salt, true); }
                finally { CryptographicOperations.ZeroMemory(key); }
            }

            byte[] original = Encrypt(keys, Payload, "file");
            byte[] replacement = Encrypt(keys, ReplacementPayload, "replacement");
            var entry = new E2eeFileEntry
            {
                FileId = "file", EncryptedName = keys.EncryptName(Name), EncryptedLength = original.Length,
                ChunkCount = 1, ContentGeneration = generation, CreatedAt = DateTimeOffset.UnixEpoch, ModifiedAt = DateTimeOffset.UnixEpoch,
            };
            _handler = new SampleHandler(entry, original, replacement);
            var authorization = new MountAuthorizationHandler(_handler, Diagnostics.Add);
            authorization.BeginMountedRequests();
            _http = new HttpClient(authorization) { BaseAddress = new Uri("https://unit.test"), Timeout = TimeSpan.FromSeconds(15) };
            _fileSystem = new E2eeFileSystem(new CistaNasApiClient(_http), "docs", 4096, keys,
                new E2eeFileSystemOptions { CatalogCacheDuration = TimeSpan.Zero });
        }

        public int RequestCount => _handler.RequestCount;
        public TaskCompletionSource FirstChunkRequested => _handler.FirstChunkRequested;
        public TaskCompletionSource ReleaseChunk => _handler.ReleaseChunk;
        public void RejectSession() => _handler.RejectSession = true;
        public void ReplaceCatalogFile() => _handler.ReplaceCatalogFile();
        public void RemoveCatalogFile(bool directoryReplacement) => _handler.RemoveCatalogFile(directoryReplacement);

        public E2eeFuseAdapter CreateAdapter(string path)
            => new(_fileSystem, new E2eeFuseMountOptions
            {
                MountPoint = path, ReadOnly = true, PinOpenFileVersions = true,
            });

        public void Dispose()
        {
            _fileSystem.Dispose();
            _http.Dispose();
        }
    }

    private sealed class SampleHandler : HttpMessageHandler
    {
        public int RequestCount;
        public volatile bool RejectSession;
        public TaskCompletionSource FirstChunkRequested { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseChunk { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly E2eeFileEntry _originalEntry;
        private readonly byte[] _chunk;
        private readonly byte[] _replacementChunk;
        private volatile E2eeFileEntry _currentEntry;
        private volatile int _removeFile;

        public SampleHandler(E2eeFileEntry entry, byte[] chunk, byte[] replacementChunk)
            => (_originalEntry, _currentEntry, _chunk, _replacementChunk) = (entry, entry, chunk, replacementChunk);

        public void ReplaceCatalogFile() => _currentEntry = new E2eeFileEntry
        {
            FileId = "replacement", EncryptedName = _originalEntry.EncryptedName,
            EncryptedLength = _replacementChunk.Length, ChunkCount = _originalEntry.ChunkCount,
            CreatedAt = _originalEntry.CreatedAt, ModifiedAt = _originalEntry.ModifiedAt.AddSeconds(1),
        };

        public void RemoveCatalogFile(bool directoryReplacement) => _removeFile = directoryReplacement ? 2 : 1;

        private E2eeListEntriesResponse CurrentCatalog() => _removeFile switch
        {
            1 => new(),
            2 => new()
            {
                Directories = [new E2eeDirectoryEntry { DirectoryId = "dir", EncryptedName = _originalEntry.EncryptedName,
                    CreatedAt = _originalEntry.CreatedAt, ModifiedAt = _originalEntry.ModifiedAt }],
            },
            _ => new() { Files = [_currentEntry] },
        };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref RequestCount);
            if (RejectSession)
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            if (request.Method != HttpMethod.Get)
                throw new InvalidOperationException("The read-only mount must not mutate remote data.");

            string path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v1/e2ee/docs/download-chunk/file/0")
            {
                FirstChunkRequested.TrySetResult();
                await ReleaseChunk.Task.WaitAsync(ct);
            }

            HttpContent content = path switch
            {
                "/api/v1/e2ee/docs/entries" => JsonContent.Create(CurrentCatalog()),
                "/api/v1/e2ee/docs/download-chunk/file/0" => new ByteArrayContent(_chunk),
                "/api/v1/e2ee/docs/chunk-hash/file/0" => JsonContent.Create(new { hash = Convert.ToHexString(SHA256.HashData(_chunk)), revision = 0 }),
                "/api/v1/e2ee/docs/download-chunk/replacement/0" => new ByteArrayContent(_replacementChunk),
                "/api/v1/e2ee/docs/chunk-hash/replacement/0" => JsonContent.Create(new { hash = Convert.ToHexString(SHA256.HashData(_replacementChunk)), revision = 0 }),
                _ => throw new InvalidOperationException($"Unexpected endpoint: {request.RequestUri.AbsolutePath}"),
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        }
    }
}

internal sealed class KernelSmb3FactAttribute : FactAttribute
{
    public KernelSmb3FactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_TEST_ISOLATED_SAMBA") != "1")
            Skip = "Requires the isolated Samba wire-test runner with /dev/fuse.";
    }
}

internal sealed class KernelFuseFactAttribute : FactAttribute
{
    public KernelFuseFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("CISTANAS_TEST_KERNEL_FUSE") != "1")
            Skip = "Set CISTANAS_TEST_KERNEL_FUSE=1 on a Linux host with FUSE3 and /dev/fuse.";
    }
}
