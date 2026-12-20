var builder = DistributedApplication.CreateBuilder(args);

// CistaNAS は単一プロセス構成。Service 層 / Blazor / /api/v1 はすべて Web に集約し、
// VolumeService(Singleton) のマウント状態を Blazor と REST で共有する。
var web = builder.AddProject<Projects.CistaNAS_Web>("webfrontend")
    .WithExternalHttpEndpoints()
    .WithHttpHealthCheck("/health");

bool enableSeaweedFs = string.Equals(builder.Configuration["ENABLE_SEAWEEDFS"], "true", StringComparison.OrdinalIgnoreCase);
bool enableRustFs = string.Equals(builder.Configuration["ENABLE_RUSTFS"], "true", StringComparison.OrdinalIgnoreCase);
if (enableSeaweedFs && enableRustFs)
    throw new InvalidOperationException("Enable only one bundled S3 backend.");

if (enableSeaweedFs)
{
    var accessKey = builder.AddParameter("seaweedfs-access-key", RequireSetting("SEAWEEDFS_ACCESS_KEY"), secret: true);
    var secretKey = builder.AddParameter("seaweedfs-secret-key", RequireSetting("SEAWEEDFS_SECRET_KEY"), secret: true);
    var bucket = builder.Configuration["SEAWEEDFS_BUCKET"] ?? "cistanas";
    const string imageDigest = "f26673b1a6c7545d8b68f70513ebe07b71d2c5d1173357039e5b679bcb5ea168";
    var seaweed = builder.AddContainer("seaweedfs", "chrislusf/seaweedfs", "4.58")
        .WithImageSHA256(imageDigest)
        .WithHttpEndpoint(targetPort: 8333, name: "s3")
        .WithEnvironment("AWS_ACCESS_KEY_ID", accessKey)
        .WithEnvironment("AWS_SECRET_ACCESS_KEY", secretKey)
        .WithVolume("seaweedfs-data", "/data")
        .WithArgs("mini", "-dir=/data", "-s3.port=8333", $"-bucket={bucket}", "-s3.autoCreateBucket=false")
        .WithHttpHealthCheck(path: "/readyz", endpointName: "s3");

    var endpoint = seaweed.GetEndpoint("s3");
    web.WithEnvironment("CistaNas__Storage__Provider", "s3")
        .WithEnvironment("CistaNas__Storage__BucketOrContainer", bucket)
        .WithEnvironment("CistaNas__Storage__RegionOrConnectionString", "us-east-1")
        .WithEnvironment("CistaNas__DataRoot", Path.Combine(builder.AppHostDirectory, "data-seaweedfs"))
        .WithEnvironment("AWS_ACCESS_KEY_ID", accessKey)
        .WithEnvironment("AWS_SECRET_ACCESS_KEY", secretKey)
        .WithEnvironment("CistaNas__Storage__EndpointOverride", endpoint)
        .WaitFor(seaweed);
}

string RequireSetting(string key) => builder.Configuration[key] is { } value && !string.IsNullOrWhiteSpace(value)
    ? value
    : throw new InvalidOperationException($"Set {key} before enabling SeaweedFS.");

// Legacy: RustFS（S3 互換ストレージ）は環境変数 ENABLE_RUSTFS=true 時のみ起動。
// デフォルトは local ストレージで本番影響なし。テストやローカル S3 検証で有効化。
if (enableRustFs)
{
    var rustFsAccessKey = string.IsNullOrWhiteSpace(builder.Configuration["RUSTFS_ACCESS_KEY"])
        ? "cistanas-dev-admin"
        : builder.Configuration["RUSTFS_ACCESS_KEY"]!;
    var rustFsSecretKey = string.IsNullOrWhiteSpace(builder.Configuration["RUSTFS_SECRET_KEY"])
        ? "cistanas-dev-secret-2026"
        : builder.Configuration["RUSTFS_SECRET_KEY"]!;
    var rustFsImage = builder.Configuration["RUSTFS_IMAGE"];
    var rustFs = builder.AddContainer(
            "rustfs",
            string.IsNullOrWhiteSpace(rustFsImage) ? "rustfs/rustfs:1.0.7" : rustFsImage)
        .WithHttpEndpoint(targetPort: 9000, name: "s3")
        .WithHttpEndpoint(targetPort: 9001, name: "console")
        .WithEnvironment("RUSTFS_ACCESS_KEY", rustFsAccessKey)
        .WithEnvironment("RUSTFS_SECRET_KEY", rustFsSecretKey)
        .WithEnvironment("RUSTFS_ADDRESS", ":9000")
        .WithEnvironment("RUSTFS_CONSOLE_ADDRESS", ":9001")
        .WithEnvironment("RUSTFS_CONSOLE_ENABLE", "true")
        .WithEnvironment("RUSTFS_OBS_LOGGER_LEVEL", "error")
        .WithVolume("rustfs-data", "/data")
        .WithArgs("/data")
        .WithHttpHealthCheck(path: "/health", endpointName: "s3");

    // RustFS 有効時は webfrontend を S3 バックエンドに自動切替。
    var s3Endpoint = rustFs.GetEndpoint("s3");
    web.WithEnvironment("CistaNas__Storage__Provider", "s3")
       .WithEnvironment("AWS_ACCESS_KEY_ID", rustFsAccessKey)
       .WithEnvironment("AWS_SECRET_ACCESS_KEY", rustFsSecretKey)
       .WithEnvironment(context =>
       {
           // S3StorageProvider が期待する EndpointOverride を RustFS の動的エンドポイントで上書き
           context.EnvironmentVariables["CistaNas__Storage__EndpointOverride"] = s3Endpoint.Url;
       })
       .WaitFor(rustFs);
}

builder.Build().Run();
