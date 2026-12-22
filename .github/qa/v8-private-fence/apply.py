from pathlib import Path
p=Path("CistaNAS.Web/Program.cs")
s=p.read_text()
anchor = """var cista = builder.Configuration.GetSection(CistaNasOptions.SectionName)
    .Get<CistaNasOptions>() ?? new CistaNasOptions();"""
if s.count(anchor)!=1: raise RuntimeError("fixture anchor changed")
s=s.replace(anchor,anchor+"""
//
// QA-only overlay: the public V8 options and route map intentionally do not change.
//
using var v8PrivateLease = BuildV8PrivateQualificationFence();
IDisposable? BuildV8PrivateQualificationFence()
{
    string? profile = builder.Configuration["V8StartupQualification:Profile"];
    if (profile is null or "off") return null;
    if (profile != "local-fence-only" || !builder.Environment.IsEnvironment("V8StartupQualification"))
        throw new InvalidOperationException("V8_QUALIFIER_PROFILE_REFUSED");
    if (schemeMode != "https-redirect") throw new InvalidOperationException("V8_QUALIFIER_HTTPS_REQUIRED");
    if (!cista.V8.EnrollmentEnabled || !cista.V8.ReceiverSlotManagementEnabled || cista.V8.DeploymentId == Guid.Empty)
        throw new InvalidOperationException("V8_QUALIFIER_STABLE_DEPLOYMENT_REQUIRED");
    if (!string.Equals(cista.Database.Provider, "sqlite", StringComparison.Ordinal) ||
        !string.Equals(cista.Storage.Provider, "local", StringComparison.Ordinal) || !cista.Storage.EnableImmutableCreate)
        throw new InvalidOperationException("V8_QUALIFIER_PROVIDER_REFUSED");
    if (cista.Backup.Enabled)
        throw new InvalidOperationException("V8_QUALIFIER_STOCK_BACKUP_REFUSED");
    string? explicitRoot = Environment.GetEnvironmentVariable("CISTANAS_QA_STARTUP_ROOT");
    if (explicitRoot is null || !Path.IsPathFullyQualified(explicitRoot) || cista.DataRoot != explicitRoot)
        throw new InvalidOperationException("V8_QUALIFIER_IDENTITY");
    var descriptor = V8PrivateLocalFence.ReadScope(Path.Combine(explicitRoot, ".approved-v8-fixture-scope.json"));
    string expectedDb = Path.Combine(explicitRoot, "cista.db");
    string expectedIdentity = System.Text.Json.JsonSerializer.Serialize(new[] { "local", explicitRoot });
    if (descriptor.DeploymentId != cista.V8.DeploymentId || descriptor.DbFile != expectedDb
        || cista.Database.ConnectionString != expectedDb || descriptor.ObjectRoot != explicitRoot
        || descriptor.ExpectedStorageIdentity != expectedIdentity)
        throw new InvalidOperationException("V8_QUALIFIER_IDENTITY");
    // This is not a paired-backup attestation or a writer mode: no routes are added.
    var lease = V8PrivateLocalFence.Acquire(explicitRoot);
    try
    {
        if (!int.TryParse(builder.Configuration["V8StartupQualification:Port"], out int port)
            || port is < 24001 or > 24009)
            throw new InvalidOperationException("V8_QUALIFIER_BINDING");
        builder.WebHost.ConfigureKestrel(k => k.Listen(System.Net.IPAddress.Loopback, port, l => l.UseHttps()));
        return lease;
    }
    catch { lease.Dispose(); throw; }
}
""")
p.write_text(s)
