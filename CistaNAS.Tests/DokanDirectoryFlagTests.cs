using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Principal;
using CistaNAS.Client;
using CistaNAS.Client.Api;
using CistaNAS.FileSystem;
using DokanNet;
using Xunit;
using DokanFileAccess = DokanNet.FileAccess;

namespace CistaNAS.Tests;

public class DokanDirectoryFlagTests
{
    [Theory]
    [InlineData(true, FileAttributes.Normal)]
    [InlineData(false, FileAttributes.Directory)]
    public async Task DirectoryRequestUsesTheDirectoryEndpoint(bool fromDokanInfo, FileAttributes attributes)
    {
        using var server = new DirectoryApi();
        using var http = new HttpClient(server) { BaseAddress = new Uri("http://test/") };
        using var core = new E2eeFileSystem(new CistaNasApiClient(http), "fixture", 32768, new E2eeKeyRing(new byte[32]));
        using var fs = new CistaNasE2eeDokanFileSystem(core);
        var info = new FileInfoStub { IsDirectory = fromDokanInfo };
        Assert.Equal(DokanResult.Success, fs.CreateFile(@"\empty-folder", DokanFileAccess.GenericWrite,
            FileShare.ReadWrite, FileMode.CreateNew, FileOptions.None, attributes, info));
        Assert.True(info.IsDirectory);
        Assert.Equal(1, server.DirectoryCreates);
        Assert.Equal(0, server.FileCreates);
        var actual = Assert.Single(await core.ListDirectoryAsync(""));
        Assert.True(actual.IsDirectory);
        Assert.Equal("empty-folder", actual.Name);
        fs.Cleanup(@"\empty-folder", info);
    }

    private sealed class DirectoryApi : HttpMessageHandler
    {
        private E2eeDirectoryEntry? _entry;
        public int DirectoryCreates { get; private set; }
        public int FileCreates { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method == HttpMethod.Get && path.EndsWith("/entries", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new E2eeListEntriesResponse
                {
                    Directories = _entry is null ? [] : [_entry],
                    Revision = _entry is null ? 0 : 1
                }) };
            if (request.Method == HttpMethod.Post && path.EndsWith("/directories", StringComparison.Ordinal))
            {
                DirectoryCreates++;
                var m = await request.Content!.ReadFromJsonAsync<E2eeCreateDirectoryRequest>(cancellationToken: ct);
                _entry = new E2eeDirectoryEntry { DirectoryId = m!.DirectoryId!, EncryptedName = m.EncryptedName,
                    ParentDirectoryId = m.ParentDirectoryId, CreatedAt = DateTimeOffset.UnixEpoch, ModifiedAt = DateTimeOffset.UnixEpoch };
                return new HttpResponseMessage(HttpStatusCode.Created) { Content = JsonContent.Create(_entry) };
            }
            if (request.Method == HttpMethod.Post && path.EndsWith("/create-file", StringComparison.Ordinal)) FileCreates++;
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private sealed class FileInfoStub : IDokanFileInfo
    {
        public object? Context { get; set; }
        public bool DeletePending { get; set; }
        public bool IsDirectory { get; set; }
        public bool NoCache { get; set; }
        public bool PagingIo { get; set; }
        public int ProcessId => 1;
        public bool SynchronousIo { get; set; }
        public bool WriteToEndOfFile { get; set; }
        public WindowsIdentity GetRequestor() => throw new NotSupportedException();
        public bool TryResetTimeout(int milliseconds) => true;
    }
}
