using System.Data;
using CistaNAS.Web.Identity;
using CistaNAS.Web.Storage;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Refuse unqualified ordinary startup if either side carries a V8 writer
/// marker. No migration, claim change, provider qualification, or recovery here.</summary>
internal static class V8OrdinaryWriterAdmissionGuard
{
    internal static async Task RequireUnmarkedStorageAsync(IStorageProvider storage, CancellationToken ct)
    {
        // Local and S3 have an exact bounded marker reader. Other providers
        // are never writer-admitted, but must refuse an accidentally copied marker.
        bool marked = storage is LocalStorageProvider or S3StorageProvider
            ? await V8WriterStorageAdmission.ReadAsync(storage, ct) is not null
            : await storage.ExistsAsync(V8WriterStorageAdmission.Key, ct);
        if (marked) throw new InvalidOperationException("A V8 writer storage marker requires explicit verified V8 admission; ordinary startup refused.");
    }

    internal static async Task RefusePostgreSqlClaimAsync(AppDbContext db, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql()) return; // existing local SQLite guard remains in place
        if (db.Database.CurrentTransaction is not null || db.Database.GetDbConnection() is not NpgsqlConnection connection
            || connection.State != ConnectionState.Closed)
            throw new InvalidOperationException("A fresh PostgreSQL context is required for the V8 ordinary startup guard.");
        try { await db.Database.OpenConnectionAsync(ct); }
        // A genuinely absent database cannot contain an admission record. This
        // preserves existing first-start database creation, not other connection errors.
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.InvalidCatalogName) { return; }
        try
        {
            await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
            await using (var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, tx))
                await readOnly.ExecuteNonQueryAsync(ct);
            // The writer logical-cut verifier requires public schema. Refuse
            // ambiguous/malformed relations as well as every nonempty admission table.
            await using var schema = new NpgsqlCommand("SELECT c.relkind::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='V8LocalWriterAdmissions'", connection, tx);
            var kind = await schema.ExecuteScalarAsync(ct);
            if (kind is null) return; // older schema / fresh database, no admission
            if (kind is not string relation || relation != "r")
                throw new InvalidDataException("Unexpected PostgreSQL V8 writer admission relation.");
            await using var exists = new NpgsqlCommand("SELECT EXISTS(SELECT 1 FROM public.\"V8LocalWriterAdmissions\")", connection, tx);
            if (await exists.ExecuteScalarAsync(ct) is not false)
                throw new InvalidOperationException("A durable V8 PostgreSQL writer claim requires explicit verified admission; ordinary startup refused.");
        }
        finally { await db.Database.CloseConnectionAsync(); }
    }
}
