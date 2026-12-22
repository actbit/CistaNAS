from pathlib import Path
p=Path("CistaNAS.Web/Program.cs")
s=p.read_text()
marker="builder.Services.AddCistaNasServices(cista);"
assert s.count(marker)==1
# Only compiled by the isolated QA workflow. Nothing in this file is published to the product branch.
s=s.replace(marker,'''var qaEnabled = builder.Configuration.GetValue<bool>("V8StartupFixture:Enabled");
var qaSeed = builder.Configuration.GetValue<bool>("V8StartupFixture:Seed");
if (qaEnabled || qaSeed)
{
    var qaRoot = Environment.GetEnvironmentVariable("CISTANAS_QA_STARTUP_ROOT");
    if (!qaEnabled || !builder.Environment.IsEnvironment("V8StartupFixture")
        || cista.V8.DeploymentId == Guid.Empty || !cista.V8.EnrollmentEnabled
        || !cista.V8.ReceiverSlotManagementEnabled
        || !string.Equals(cista.Database.Provider, "sqlite", StringComparison.Ordinal)
        || !string.Equals(cista.Storage.Provider, "local", StringComparison.Ordinal)
        || !string.Equals(schemeMode, "https-redirect", StringComparison.Ordinal)
        || string.IsNullOrWhiteSpace(qaRoot) || !Path.IsPathFullyQualified(qaRoot)
        || !string.Equals(Path.GetFullPath(qaRoot), Path.GetFullPath(cista.DataRoot), StringComparison.Ordinal)
        || !File.Exists(Path.Combine(qaRoot, ".isolated-v8-startup-fixture"))
        || !string.Equals(cista.Database.ConnectionString, Path.Combine(qaRoot, "fixture.db"), StringComparison.Ordinal)
        || cista.Backup.Enabled)
        throw new InvalidOperationException("V8_STARTUP_FIXTURE_CONFIGURATION_REJECTED");
    builder.WebHost.ConfigureKestrel(k => k.Listen(System.Net.IPAddress.Loopback, 25443, l => l.UseHttps()));
}
'''+marker+'''
if (qaEnabled)
{
    builder.Services.AddScoped<CistaNAS.Web.Services.V8.V8VolumeBootstrap>();
    builder.Services.AddScoped<CistaNAS.Web.Services.V8.V8SignedAttachmentService>();
}
''')
marker="app.MapConfiguredV8PasswordVault(cista.V8);"
assert s.count(marker)==1
s=s.replace(marker,marker+'''
if (qaEnabled)
{
    app.Use(async (HttpContext context, RequestDelegate next) =>
    {
        await next(context);
        if (HttpMethods.IsGet(context.Request.Method) && context.Response.StatusCode == 200
            && context.Request.Path.Value is { } path && path.StartsWith("/api/v8/receiver-slots/", StringComparison.Ordinal))
        {
            var pieces = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (pieces.Length == 8 && pieces[6] == "files")
                Console.WriteLine("QA_PDF_RECIPIENT_DESCRIPTOR_200");
            if (pieces.Length == 10 && pieces[6] == "files" && pieces[8] == "chunks")
                Console.WriteLine("QA_PDF_RECIPIENT_CHUNK_200");
        }
    });
    // A single immutable local store is held across the seed and read-only restarts.
    // Normal product dependency registration and protection settings remain unchanged.
    var qaObjects = new LocalStorageProvider(Path.Combine(cista.DataRoot, "v8-startup-fixture-objects"),
        enableImmutableCreate: true);
    app.MapV8OwnerVolumes(cista.V8.DeploymentId);
    app.MapV8SlotDelivery(cista.V8.DeploymentId);
    app.MapV8PinnedFileReads(cista.V8.DeploymentId, qaObjects);
    app.MapV8NamespaceReads(cista.V8.DeploymentId, qaObjects);
    if (qaSeed)
        app.MapV8NamedAdmittedFileWrites(cista.V8.DeploymentId, qaObjects);
}
''')
p.write_text(s)
