using System.Buffers.Binary;
using System.Data;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Web.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Npgsql;

namespace CistaNAS.Web.Services.V8;

/// <summary>Bounded logical V8 PostgreSQL snapshot digest, for comparing an externally
/// stopped source with an independent restore. Not a writer fence or a replacement
/// for signed owner cuts and exact encrypted object verification. The admission record
/// itself is excluded; it must be compared separately with the storage marker.</summary>
internal static class V8PostgreSqlLogicalCut
{
    private const long MaxBytes = 256L * 1024 * 1024;
    private const string ClaimTable = "V8LocalWriterAdmissions";
    private const string PreviousSlotMigration = "20261228220801_V8ExpandedInitialOverlayCandidates";
    private const string SlotMigration = "20270102031001_V8ReceiverSlotPolicyHistory";
    private sealed record Column(string Name, string Type, string Binary, bool Text);
    private sealed record Table(string Name, Column[] Columns, string[] Order);

    internal static Task<string> ComputeAsync(AppDbContext db, CancellationToken ct = default)
        => ComputeMappedAsync(db, legacy: false, ct);

    // Migration-only proof of the immediately preceding physical schema.
    // This is never a normal writer/admission digest override: the fixed old
    // table/column set must exist physically, the complete old migration set
    // must match, and all remaining fields use the original v1 framing.
    // A current, partial, or otherwise changed schema is refused.
    internal static async Task<string> ComputePreviousSlotHistoryAsync(AppDbContext db, CancellationToken ct = default)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null)
            throw new InvalidDataException("The isolated previous PostgreSQL migration boundary is required.");
        var migrations = db.Database.GetMigrations().ToArray();
        if (migrations.Length < 2 || migrations[^2] != PreviousSlotMigration || migrations[^1] != SlotMigration
            || !(await db.Database.GetAppliedMigrationsAsync(ct)).SequenceEqual(migrations[..^1]))
            throw new InvalidDataException("The PostgreSQL schema is not the exact supported prior slot-policy migration.");
        return await ComputeMappedAsync(db, legacy: false, ct, previousSlotHistory: true);
    }

    // A separate domain: same-server coexistence must also verify the shared
    // Identity/legacy catalogue tables, not mistake the V8-only cut for a backup
    // of the whole service. Preserve the original V8 digest byte-for-byte.
    internal static Task<string> ComputeLegacyAsync(AppDbContext db, CancellationToken ct = default)
        => ComputeMappedAsync(db, legacy: true, ct);

    // Only stopped named-initial recovery uses the exact single-row exclusion.
    // The ordinary full digest and its domain remain byte-for-byte unchanged.
    internal static Task<string> ComputeNamedInitialRecoveryAsync(AppDbContext db,
        CistaNAS.Shared.Crypto.V8.V8SequentialReservation? excluded, CancellationToken ct = default)
        => ComputeMappedAsync(db, legacy: false, ct, excluded);

    private static async Task<string> ComputeMappedAsync(AppDbContext db, bool legacy, CancellationToken ct,
        CistaNAS.Shared.Crypto.V8.V8SequentialReservation? excluded = null, bool previousSlotHistory = false)
    {
        if (!db.Database.IsNpgsql() || db.Database.CurrentTransaction is not null
            || db.Database.GetDbConnection() is not NpgsqlConnection connection || connection.State != ConnectionState.Closed)
            throw new InvalidOperationException("A fresh PostgreSQL context is required for the stopped V8 digest.");
        if (legacy && excluded is not null || previousSlotHistory && (legacy || excluded is not null))
            throw new InvalidOperationException("A prior-schema proof cannot combine with any recovery exclusion or legacy domain.");
        bool Included(string name) => legacy ? !name.StartsWith("V8", StringComparison.Ordinal)
            : name.StartsWith("V8", StringComparison.Ordinal) && name != ClaimTable
                && (!previousSlotHistory || name != "V8SlotPolicyHistory");
        var tables = db.Model.GetEntityTypes().Where(e => e.GetTableName() is { } n && Included(n))
            .Select(e =>
            {
                string table = e.GetTableName()!;
                if (e.GetSchema() is not (null or "public")) throw new InvalidDataException("Unsupported V8 PostgreSQL schema.");
                var store = StoreObjectIdentifier.Table(table, e.GetSchema());
                var columns = e.GetProperties()
                    .Where(p => !previousSlotHistory || table != "V8SlotVolumes" || p.GetColumnName(store) != "PolicyGeneration")
                    .Select(p => MakeColumn(p.GetColumnName(store)!, p.ClrType, p.GetColumnType(store)!, legacy))
                    .OrderBy(c => c.Name, StringComparer.Ordinal).ToArray();
                if (columns.Length == 0 || columns.Select(c => c.Name).Distinct(StringComparer.Ordinal).Count() != columns.Length)
                    throw new InvalidDataException("Unexpected V8 PostgreSQL column mapping.");
                var keys = e.FindPrimaryKey()?.Properties.Select(p => p.GetColumnName(store)!).ToArray()
                    ?? throw new InvalidDataException("A stable V8 primary key is required.");
                return new Table(table, columns, keys.Select(k => Quote(k) + (columns.Single(c => c.Name == k).Text ? " COLLATE pg_catalog.\"C\"" : "")).ToArray());
            }).OrderBy(t => t.Name, StringComparer.Ordinal).ToArray();
        if (tables.Length == 0 || tables.Select(t => t.Name).Distinct(StringComparer.Ordinal).Count() != tables.Length)
            throw new InvalidDataException("Unexpected V8 PostgreSQL table mapping.");

        await db.Database.OpenConnectionAsync(ct);
        try
        {
            await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
            await using (var readOnly = new NpgsqlCommand("SET TRANSACTION READ ONLY", connection, tx))
                await readOnly.ExecuteNonQueryAsync(ct);
            if (previousSlotHistory)
            {
                var applied = new List<string>();
                await using (var history = new NpgsqlCommand("SELECT \"MigrationId\" FROM public.\"__EFMigrationsHistory\" ORDER BY \"MigrationId\" COLLATE pg_catalog.\"C\"", connection, tx))
                await using (var reader = await history.ExecuteReaderAsync(ct))
                    while (await reader.ReadAsync(ct)) applied.Add(reader.GetString(0));
                var known = db.Database.GetMigrations().ToArray();
                if (known.Length < 2 || known[^2] != PreviousSlotMigration || known[^1] != SlotMigration
                    || !applied.SequenceEqual(known[..^1]))
                    throw new InvalidDataException("The exact prior PostgreSQL migration set changed in the stopped snapshot.");
            }
            // Reject unmapped V8 tables/columns and changed physical types rather
            // than certifying a partial digest after an unexpected migration.
            var actual = new List<(string Table, string Column, string Type)>();
            string schemaSql = legacy
                ? "SELECT table_name, column_name, udt_name FROM information_schema.columns WHERE table_schema = 'public' AND left(table_name, 2) <> 'V8' AND table_name <> '__EFMigrationsHistory'"
                : "SELECT table_name, column_name, udt_name FROM information_schema.columns WHERE table_schema = 'public' AND left(table_name, 2) = 'V8' AND table_name <> 'V8LocalWriterAdmissions'";
            await using (var schema = new NpgsqlCommand(schemaSql, connection, tx))
            await using (var rows = await schema.ExecuteReaderAsync(ct))
                while (await rows.ReadAsync(ct))
                {
                    if (actual.Count >= tables.Sum(t => t.Columns.Length))
                        throw new InvalidDataException("Unexpected extra PostgreSQL V8 columns.");
                    actual.Add((rows.GetString(0), rows.GetString(1), rows.GetString(2)));
                }
            var expected = tables.SelectMany(t => t.Columns.Select(c => (t.Name, c.Name, c.Type))).ToArray();
            if (actual.Count != expected.Length || !actual.OrderBy(x => x.Table, StringComparer.Ordinal).ThenBy(x => x.Column, StringComparer.Ordinal).SequenceEqual(expected))
                throw new InvalidDataException("The PostgreSQL V8 schema does not match the digest model.");

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            try
            {
                Field(0, legacy ? "CistaNAS/mixed/legacy-postgresql-logical-cut/v1" : "CistaNAS/v8/postgresql-logical-cut/v1");
                const string exact = "\"DeploymentId\" = @deployment AND \"VolumeId\" = @volume AND \"FileId\" = @file AND \"SaveId\" = @save";
                if (excluded is not null)
                {
                    await using var count = new NpgsqlCommand("SELECT count(*) FROM public.\"V8SequentialAdmissions\" WHERE " + exact, connection, tx);
                    BindCandidate(count);
                    if (await count.ExecuteScalarAsync(ct) is not long n || n != 1)
                        throw new InvalidDataException("The exact inspected logical candidate is missing.");
                }
                foreach (var table in tables)
                {
                    Field(1, table.Name);
                    foreach (var col in table.Columns) { Field(2, col.Name); Field(9, col.Type); }
                    // The selected length precedes each binary value, so large bytea/text
                    // never needs to be materialized in managed memory. Fixed network-order
                    // encodings and explicit UTF-8/C ordering are locale independent.
                    string select = string.Join(',', table.Columns.Select(c => $"coalesce(pg_catalog.octet_length({c.Binary}), -1), {c.Binary}"));
                    bool excludeCandidate = excluded is not null && table.Name == "V8SequentialAdmissions";
                    string filter = excludeCandidate ? " WHERE NOT (" + exact + ")" : "";
                    await using var command = new NpgsqlCommand($"SELECT {select} FROM public.{Quote(table.Name)}{filter} ORDER BY {string.Join(',', table.Order)}", connection, tx);
                    if (excludeCandidate) BindCandidate(command);
                    await using var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, ct);
                    while (await reader.ReadAsync(ct))
                    {
                        Header(3, 0);
                        for (int i = 0; i < table.Columns.Length; i++)
                        {
                            int length = reader.GetInt32(i * 2);
                            if (length == -1)
                            {
                                if (!await reader.IsDBNullAsync(i * 2 + 1, ct)) throw new InvalidDataException("V8 null field shape changed.");
                                Header(4, 0); continue;
                            }
                            Header(5, length);
                            using var stream = reader.GetStream(i * 2 + 1);
                            for (int remaining = length; remaining > 0;)
                            {
                                int count = Math.Min(remaining, buffer.Length);
                                await stream.ReadExactlyAsync(buffer.AsMemory(0, count), ct);
                                hash.AppendData(buffer.AsSpan(0, count)); remaining -= count;
                            }
                            if (await stream.ReadAsync(buffer.AsMemory(0, 1), ct) != 0) throw new InvalidDataException("V8 field length changed.");
                        }
                    }
                    Header(8, 0);
                }
                if (legacy)
                {
                    // PostgreSQL Identity claim IDs use owned sequences. A row-only
                    // digest could accept a restore with a broken future ID counter.
                    // All public sequences must be tied to a known mapped legacy
                    // table/column; unknown or manually introduced ones fail closed.
                    var sequences = new List<(string Name, string Table, string Column, long Start, long Increment, long Min, long Max, long Cache, bool Cycle)>();
                    const string seqSql = "SELECT s.relname, t.relname, a.attname, q.seqstart, q.seqincrement, q.seqmin, q.seqmax, q.seqcache, q.seqcycle FROM pg_catalog.pg_class s JOIN pg_catalog.pg_namespace ns ON ns.oid=s.relnamespace JOIN pg_catalog.pg_sequence q ON q.seqrelid=s.oid LEFT JOIN pg_catalog.pg_depend d ON d.classid='pg_class'::regclass AND d.objid=s.oid AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i') LEFT JOIN pg_catalog.pg_class t ON t.oid=d.refobjid AND t.relnamespace=ns.oid LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid WHERE ns.nspname='public' AND s.relkind='S'";
                    await using (var command = new NpgsqlCommand(seqSql, connection, tx))
                    await using (var reader = await command.ExecuteReaderAsync(ct))
                        while (await reader.ReadAsync(ct))
                        {
                            if (reader.IsDBNull(1) || reader.IsDBNull(2) || sequences.Count >= 4096)
                                throw new InvalidDataException("Unexpected unowned PostgreSQL sequence.");
                            string table = reader.GetString(1), column = reader.GetString(2);
                            if (!tables.Any(t => t.Name == table && t.Columns.Any(c => c.Name == column && c.Type is "int4" or "int8")))
                                throw new InvalidDataException("Unexpected PostgreSQL sequence owner mapping.");
                            sequences.Add((reader.GetString(0), table, column, reader.GetInt64(3), reader.GetInt64(4),
                                reader.GetInt64(5), reader.GetInt64(6), reader.GetInt64(7), reader.GetBoolean(8)));
                        }
                    if (sequences.Select(s => s.Name).Distinct(StringComparer.Ordinal).Count() != sequences.Count)
                        throw new InvalidDataException("Duplicate legacy sequence ownership.");
                    foreach (var seq in sequences.OrderBy(s => s.Name, StringComparer.Ordinal))
                    {
                        Field(10, seq.Name); Field(11, seq.Table); Field(12, seq.Column);
                        foreach (long value in new[] { seq.Start, seq.Increment, seq.Min, seq.Max, seq.Cache })
                            Field(13, value.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        Field(14, seq.Cycle ? "1" : "0");
                        await using var command = new NpgsqlCommand($"SELECT last_value, is_called FROM public.{Quote(seq.Name)}", connection, tx);
                        await using var reader = await command.ExecuteReaderAsync(ct);
                        if (!await reader.ReadAsync(ct)) throw new InvalidDataException("Legacy sequence state unavailable.");
                        Field(15, reader.GetInt64(0).ToString(System.Globalization.CultureInfo.InvariantCulture));
                        Field(16, reader.GetBoolean(1) ? "1" : "0");
                        if (await reader.ReadAsync(ct)) throw new InvalidDataException("Unexpected legacy sequence state.");
                    }
                }
                return Convert.ToHexString(hash.GetHashAndReset());

                void BindCandidate(NpgsqlCommand command)
                {
                    var f = excluded!.Target.File;
                    command.Parameters.AddWithValue("deployment", f.DeploymentId);
                    command.Parameters.AddWithValue("volume", f.VolumeId);
                    command.Parameters.AddWithValue("file", f.FileId);
                    command.Parameters.AddWithValue("save", excluded.SaveId);
                }
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }

            void Field(byte tag, string value)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(value);
                Header(tag, bytes.Length); hash.AppendData(bytes);
            }
            void Header(byte tag, int length)
            {
                if (length < 0 || length > MaxBytes - total - 5) throw new InvalidDataException("The V8 PostgreSQL logical cut exceeds its digest budget.");
                total += 5L + length;
                Span<byte> header = stackalloc byte[5]; header[0] = tag;
                BinaryPrimitives.WriteInt32BigEndian(header[1..], length); hash.AppendData(header);
            }
        }
        finally { await db.Database.CloseConnectionAsync(); }
    }

    private static Column MakeColumn(string name, Type type, string storeType, bool legacy)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        string q = Quote(name);
        if (type == typeof(string) && (storeType == "text" || storeType.StartsWith("character varying", StringComparison.Ordinal)))
            return new(name, storeType == "text" ? "text" : "varchar", $"pg_catalog.convert_to({q}, 'UTF8')", true);
        if (type == typeof(byte[]) && storeType == "bytea") return new(name, "bytea", q, false);
        if (type == typeof(Guid) && storeType == "uuid") return new(name, "uuid", $"pg_catalog.uuid_send({q})", false);
        if (type == typeof(bool) && storeType == "boolean") return new(name, "bool", $"pg_catalog.boolsend({q})", false);
        if (type == typeof(int) && storeType == "integer") return new(name, "int4", $"pg_catalog.int4send({q})", false);
        if (type == typeof(long) && storeType == "bigint") return new(name, "int8", $"pg_catalog.int8send({q})", false);
        if (legacy && (type == typeof(DateTimeOffset) || type == typeof(DateTime)) && storeType == "timestamp with time zone")
            return new(name, "timestamptz", $"pg_catalog.timestamptz_send({q})", false);
        if (legacy && type.IsEnum && storeType == "integer") return new(name, "int4", $"pg_catalog.int4send({q})", false);
        if (legacy && type.IsEnum && storeType == "bigint") return new(name, "int8", $"pg_catalog.int8send({q})", false);
        throw new InvalidDataException("Unsupported PostgreSQL logical field type.");
    }
    private static string Quote(string text) => "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
}
