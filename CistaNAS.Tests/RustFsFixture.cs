using System.Net;
using System.Net.Http.Json;
using System.Diagnostics;
using Amazon.S3;
using Amazon.S3.Model;
using Aspire.Hosting.ApplicationModel;
using CistaNAS.Client.Api;
using Microsoft.Extensions.Logging;

namespace CistaNAS.Tests;

/// <summary>
/// Bundled S3 compatibility fixture: defaults to legacy RustFS, with an explicit
/// SeaweedFS lane that exercises the same application and S3 assertions.
/// local ストレージ版のテストをS3互換ストレージで検証する構成。
/// </summary>
public class RustFsFixture : IAsyncLifetime
{
    private DistributedApplication? _app;
    private string _tempDataRoot = "";
    private readonly string _containerLabel = "cistanas.test-fixture=" + Guid.NewGuid().ToString("N");

    public HttpClient Http { get; private set; } = null!;
    public CistaNasApiClient Api { get; private set; } = null!;
    public string Token { get; private set; } = "";
    public string RustFsEndpoint { get; private set; } = "";

    public const string DefaultAccessKey = "cistanas-dev-admin";
    public const string DefaultSecretKey = "cistanas-dev-secret-2026";
    private static bool UseSeaweedFs => Environment.GetEnvironmentVariable("CISTANAS_TEST_SEAWEEDFS") == "1";
    public static string AccessKey => Environment.GetEnvironmentVariable(
        UseSeaweedFs ? "SEAWEEDFS_ACCESS_KEY" : "RUSTFS_ACCESS_KEY") is { Length: > 0 } value
        ? value
        : DefaultAccessKey;
    public static string SecretKey => Environment.GetEnvironmentVariable(UseSeaweedFs ? "SEAWEEDFS_SECRET_KEY" : "RUSTFS_SECRET_KEY") is { Length: > 0 } value
        ? value
        : DefaultSecretKey;
    public const string Username = "admin";
    public const string Password = "initial-pw-1234";
    public const string Bucket = "cista-e2e-test";

    public async Task InitializeAsync()
    {
        // テスト専用の一時ディレクトリを作成
        var resourceName = UseSeaweedFs ? "seaweedfs" : "rustfs";
        _tempDataRoot = Path.Combine(Path.GetTempPath(), $"cista-{resourceName}-{Guid.NewGuid():N}");

        string[] args = UseSeaweedFs
            ? ["--ENABLE_RUSTFS", "false", "--ENABLE_SEAWEEDFS", "true",
                "--SEAWEEDFS_BUCKET", Bucket]
            : ["--ENABLE_SEAWEEDFS", "false", "--ENABLE_RUSTFS", "true"];
        var builder = await DistributedApplicationTestingBuilder
            .CreateAsync<Projects.CistaNAS_AppHost>(args: args);
        // Never share a development or legacy data volume with integration tests.
        var storage = builder.Resources.OfType<ContainerResource>().Single(r => r.Name == resourceName);
        foreach (var mount in storage.Annotations.OfType<ContainerMountAnnotation>()
            .Where(m => m.Target == "/data").ToArray())
            storage.Annotations.Remove(mount);
        builder.CreateResourceBuilder(storage).WithContainerRuntimeArgs("--label", _containerLabel);
        builder.Services.AddLogging(logging => logging.AddConsole().SetMinimumLevel(LogLevel.Information));

        // webfrontend の DataRoot とバケット名をテスト用に上書き
        var proj = builder.Resources
            .OfType<ProjectResource>()
            .First(r => r.Name == "webfrontend");
        builder.CreateResourceBuilder(proj)
            .WithEnvironment("CistaNas__DataRoot", _tempDataRoot)
            .WithEnvironment("CistaNas__Storage__BucketOrContainer", Bucket)
            .WithEnvironment("CistaNas__Volume__ChunkStorage", "auto")
            // テストは 1 アプリ・1 IP に大量リクエストを送るためレート制限を緩和
            // （本番既定は auth 10 / api 100 req/min のまま）
            .WithEnvironment("CistaNas__Auth__AuthRateLimitPerMinute", "100000")
            .WithEnvironment("CistaNas__Auth__ApiRateLimitPerMinute", "100000");

        _app = await builder.BuildAsync();
        // A cold source build takes longer than starting CI's prebuilt image.
        var startupTimeout = string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("RUSTFS_IMAGE"))
            ? TimeSpan.FromMinutes(10)
            : TimeSpan.FromMinutes(2);
        using var startup = new CancellationTokenSource(startupTimeout);
        await _app.StartAsync(startup.Token);
        await _app.Services.GetRequiredService<ResourceNotificationService>()
            .WaitForResourceHealthyAsync(resourceName, startup.Token);

        // Verify the authenticated S3 endpoint, not just the HTTP health probe.
        RustFsEndpoint = _app.GetEndpoint(resourceName, "s3").ToString();
        await EnsureBucketAsync(RustFsEndpoint, startup.Token);

        // HTTPS エンドポイントを取得（HTTP は HTTPS へリダイレクトされ Auth ヘッダーが剥がれる）
        var endpoint = _app.GetEndpoint("webfrontend", "https");
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        Http = new HttpClient(handler) { BaseAddress = endpoint };

        // 初期管理者作成
        var setupResp = await Http.PostAsJsonAsync("/api/v1/auth/setup",
            new { username = Username, password = Password });
        Assert.True(setupResp.IsSuccessStatusCode || setupResp.StatusCode == HttpStatusCode.Conflict);

        // ログイン
        var loginResp = await Http.PostAsJsonAsync("/api/v1/auth/login",
            new { username = Username, password = Password });
        Assert.True(loginResp.IsSuccessStatusCode,
            $"Login failed: {loginResp.StatusCode} - {await loginResp.Content.ReadAsStringAsync()}");

        var loginJson = await loginResp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>();
        Token = loginJson.GetProperty("accessToken").GetString()!;

        // ApiClient にも token を設定
        Api = new CistaNasApiClient(Http);
        Api.SetToken(Token);
    }

    /// <summary>Ensure the fixture starts with an empty bucket.</summary>
    private static async Task EnsureBucketAsync(string endpoint, CancellationToken ct)
    {
        var config = new AmazonS3Config
        {
            RegionEndpoint = Amazon.RegionEndpoint.USEast1,
            ServiceURL = endpoint,
            ForcePathStyle = true,
        };
        using var s3 = new AmazonS3Client(AccessKey, SecretKey, config);
        // The health endpoint can turn green before the S3 API accepts writes.
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                await s3.PutBucketAsync(Bucket, ct);
                break;
            }
            catch (AmazonS3Exception ex) when (ex.StatusCode == HttpStatusCode.Conflict
                                             || ex.ErrorCode == "BucketAlreadyOwnedByYou")
            {
                break;
            }
            catch (AmazonS3Exception ex) when (attempt < 3 && ex.StatusCode == HttpStatusCode.ServiceUnavailable)
            {
                await Task.Delay(TimeSpan.FromSeconds(1 << attempt), ct);
            }
        }
        Assert.Equal(0, (await s3.ListObjectsV2Async(new ListObjectsV2Request
        {
            BucketName = Bucket,
            MaxKeys = 1,
        })).S3Objects?.Count ?? 0);
    }

    public async Task DisposeAsync()
    {
        Http?.Dispose();
        if (_app is not null)
        {
            // Dispose alone can leave the started host's container running.
            // Stop its owned resources before releasing the host services.
            try { await _app.StopAsync(); }
            finally
            {
                try { await _app.DisposeAsync(); }
                finally { await RemoveOwnedTestContainersAsync(); }
            }
        }

        // テスト用データを一括削除
        if (Directory.Exists(_tempDataRoot))
        {
            try { Directory.Delete(_tempDataRoot, true); }
            catch (IOException) { /* ベストエフォート */ }
        }
    }

    private async Task RemoveOwnedTestContainersAsync()
    {
        // Aspire may leave session containers after host disposal. Select only
        // this fixture's randomly labelled containers; never prune shared data.
        string output = await RunDockerAsync("ps", "--all", "--filter", "label=" + _containerLabel,
            "--format", "{{.ID}}");
        foreach (string id in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (id.Length is < 12 or > 64 || !id.All(Uri.IsHexDigit))
                throw new IOException("Docker returned an invalid test container ID.");
            await RunDockerAsync("rm", "--force", "--volumes", id);
        }
    }

    private static async Task<string> RunDockerAsync(params string[] arguments)
    {
        var start = new ProcessStartInfo("docker")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new IOException("Unable to start Docker cleanup.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        Task<string> error = process.StandardError.ReadToEndAsync(timeout.Token);
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            throw;
        }
        string text = await output;
        string diagnostics = await error;
        if (process.ExitCode != 0) throw new IOException("Docker test cleanup failed: " + diagnostics);
        return text;
    }
}

/// <summary>
/// RustFS テストコレクション定義。RustFsFixture を1回だけ生成し、
/// コレクション内の全テストクラスで共有する。
/// </summary>
// 複数の Aspire AppHost を並行起動すると DCP のプロキシが切断される場合がある。
[CollectionDefinition("RustFS", DisableParallelization = true)]
public class RustFsTestCollection : ICollectionFixture<RustFsFixture>;
