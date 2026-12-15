using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using CistaNAS.FileSystem.Smb;
using CistaNAS.Shared.Crypto;
using SMBLibrary;

namespace CistaNAS.Fuse.Tests;

public sealed class SmbDirectoryCreateTests
{
    [Fact]
    public async Task DirectoryCreateDoesNotReloadCatalogUntilNextMetadataRead()
    {
        using var handler = new CatalogHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://fixture.test") };
        using var fs = new E2eeFileSystem(new CistaNasApiClient(http), "docs", 4096,
            new E2eeKeyRing(RandomNumberGenerator.GetBytes(E2eeCrypto.MasterKeySize)));
        using var smb = new E2eeSmbFileStore(fs);

        var status = smb.CreateFile(out var handle, out var fileStatus, "new-folder",
            AccessMask.GENERIC_WRITE, SMBLibrary.FileAttributes.Directory, default,
            CreateDisposition.FILE_CREATE, CreateOptions.FILE_DIRECTORY_FILE, null!);

        Assert.Equal(NTStatus.STATUS_SUCCESS, status);
        Assert.Equal(FileStatus.FILE_CREATED, fileStatus);
        Assert.NotNull(handle);
        Assert.Equal(new[] { "GET entries", "GET entries", "POST directories" }, handler.Calls);

        var entry = await fs.GetEntryAsync("new-folder");
        Assert.NotNull(entry);
        Assert.True(entry.IsDirectory);
        Assert.Equal(new[] { "GET entries", "GET entries", "POST directories", "GET entries" }, handler.Calls);
        Assert.Equal(NTStatus.STATUS_SUCCESS, smb.CloseFile(handle));
    }

    private sealed class CatalogHandler : HttpMessageHandler
    {
        private E2eeDirectoryEntry? _directory;
        public List<string> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Method == HttpMethod.Get && request.RequestUri?.AbsolutePath == "/api/v1/e2ee/docs/entries")
            {
                Calls.Add("GET entries");
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new E2eeListEntriesResponse
                    {
                        Revision = _directory is null ? 0 : 1,
                        Directories = _directory is null ? [] : [_directory],
                    })
                };
            }

            if (request.Method == HttpMethod.Post && request.RequestUri?.AbsolutePath == "/api/v1/e2ee/docs/directories")
            {
                Calls.Add("POST directories");
                var body = await request.Content!.ReadFromJsonAsync<E2eeCreateDirectoryRequest>(ct);
                Assert.NotNull(body);
                Assert.NotNull(body.DirectoryId);
                _directory = new E2eeDirectoryEntry
                {
                    DirectoryId = body.DirectoryId,
                    EncryptedName = body.EncryptedName,
                    ParentDirectoryId = body.ParentDirectoryId,
                };
                return new HttpResponseMessage(HttpStatusCode.Created) { Content = JsonContent.Create(_directory) };
            }

            throw new InvalidOperationException($"Unexpected fixture request: {request.Method} {request.RequestUri}");
        }
    }
}
