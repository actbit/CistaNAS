var builder = DistributedApplication.CreateBuilder(args);

// CistaNAS は単一プロセス構成。Service 層 / Blazor / /api/v1 はすべて Web に集約し、
// VolumeService(Singleton) のマウント状態を Blazor と REST で共有する。
var web = builder.AddProject<Projects.CistaNAS_Web>("webfrontend")
    .WithExternalHttpEndpoints()
    .WithHttpHealthCheck("/health");

// RustFS（S3 互換ストレージ）は環境変数 ENABLE_RUSTFS=true 時のみ起動。
// デフォルトは local ストレージで本番影響なし。テストやローカル S3 検証で有効化。
if (string.Equals(builder.Configuration["ENABLE_RUSTFS"], "true", StringComparison.OrdinalIgnoreCase))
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
