using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using CistaNAS.Shared.Crypto.V8;
using CistaNAS.Web.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;

namespace CistaNAS.Web.Services.V8;

/// <summary>Exact whole V8 logical DB comparison for an externally stopped
/// named-initial recovery. One candidate row may be excluded by the four
/// durable keys after eligibility has been independently checked. Never
/// excludes published rows, mutates a database, or substitutes for the
/// signed/byte paired verifier. Writer claim remains independently verified.</summary>
internal static class V8StoppedNamedInitialLogicalCut
{
    private const long MaxBytes = 256L * 1024 * 1024;
    private const string Admissions = "V8SequentialAdmissions";
    private const string Exact = "\"DeploymentId\" = @deployment AND \"VolumeId\" = @volume AND \"FileId\" = @file AND \"SaveId\" = @save";
    private sealed record Table(string Name, (string Name, string Type)[] Columns, string[] Keys);

    internal static Task<string> ComputeAsync(AppDbContext db,
        V8SequentialReservation? excluded, CancellationToken ct)
        => db.Database.IsNpgsql()
            ? V8PostgreSqlLogicalCut.ComputeNamedInitialRecoveryAsync(db, excluded, ct)
            : ComputeSqliteAsync(db, excluded, ct);

    private static async Task<string> ComputeSqliteAsync(AppDbContext db,
        V8SequentialReservation? excluded, CancellationToken ct)
    {
        if (!db.Database.IsSqlite() || db.ChangeTracker.HasChanges() || db.Database.CurrentTransaction is not null
            || System.Transactions.Transaction.Current is not null)
            throw new InvalidOperationException("A clean stopped SQLite recovery context is required.");
        string path = db.Database.GetDbConnection().DataSource;
        if (!Path.IsPathFullyQualified(path) || !File.Exists(path))
            throw new InvalidDataException("The stopped SQLite recovery source is not a bounded file.");
        V8NormalReadAdmission.RejectLink(path);
        V8NormalReadAdmission.RejectLink(path + "-wal");
        long fileBytes = new FileInfo(path).Length;
        long walBytes = File.Exists(path + "-wal") ? new FileInfo(path + "-wal").Length : 0;
        if (fileBytes <= 0 || fileBytes > MaxBytes || walBytes > MaxBytes - fileBytes)
            throw new InvalidDataException("The SQLite recovery database exceeds its digest budget.");
        var tables = db.Model.GetEntityTypes().Where(e => e.GetTableName() is { } n
                && n.StartsWith("V8", StringComparison.Ordinal) && n != "V8LocalWriterAdmissions")
            .Select(e =>
            {
                string table = e.GetTableName()!;
                if (e.GetSchema() is not null) throw new InvalidDataException("Unexpected SQLite V8 schema.");
                var store = StoreObjectIdentifier.Table(table, e.GetSchema());
                var columns = e.GetProperties().Select(p => (Name: p.GetColumnName(store)!, Type: p.GetColumnType(store)!))
                    .OrderBy(c => c.Name, StringComparer.Ordinal).ToArray();
                if (columns.Length == 0 || columns.Select(c => c.Name).Distinct(StringComparer.Ordinal).Count() != columns.Length)
                    throw new InvalidDataException("Unexpected SQLite V8 column mapping.");
                var keys = e.FindPrimaryKey()?.Properties.Select(p => p.GetColumnName(store)!).ToArray()
                    ?? throw new InvalidDataException("A stable V8 primary key is required.");
                return new Table(table, columns, keys);
            }).OrderBy(t => t.Name, StringComparer.Ordinal).ToArray();
        if (tables.Length == 0 || tables.Select(t => t.Name).Distinct(StringComparer.Ordinal).Count() != tables.Length)
            throw new InvalidDataException("Unexpected SQLite V8 table mapping.");
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false
        }.ToString());
        await connection.OpenAsync(ct);
        await using var tx = connection.BeginTransaction(deferred: true);
        var actualTables = new List<string>();
        await using (var schema = connection.CreateCommand())
        {
            schema.Transaction = tx;
            schema.CommandText = "SELECT name FROM sqlite_schema WHERE type='table' AND substr(name,1,2)='V8' AND name<>'V8LocalWriterAdmissions'";
            await using var result = await schema.ExecuteReaderAsync(ct);
            while (await result.ReadAsync(ct))
            {
                if (actualTables.Count >= tables.Length) throw new InvalidDataException("Unexpected extra V8 SQLite tables.");
                actualTables.Add(result.GetString(0));
            }
        }
        if (!actualTables.Order(StringComparer.Ordinal).SequenceEqual(tables.Select(t => t.Name), StringComparer.Ordinal))
            throw new InvalidDataException("SQLite V8 tables do not match the digest model.");

        if (excluded is not null)
        {
            await using var count = connection.CreateCommand();
            count.Transaction = tx;
            count.CommandText = "SELECT count(*) FROM \"V8SequentialAdmissions\" WHERE " + Exact;
            BindCandidate(count);
            if (await count.ExecuteScalarAsync(ct) is not long n || n != 1)
                throw new InvalidDataException("The exact inspected SQLite logical candidate is missing.");
        }
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long bytes = 0;
        Field(0, "CistaNAS/v8/sqlite-named-initial-logical-cut/v1"u8);
        foreach (var table in tables)
        {
            var physical = new List<(string Name, string Type)>();
            await using (var schema = connection.CreateCommand())
            {
                schema.Transaction = tx;
                schema.CommandText = $"PRAGMA table_xinfo({Quote(table.Name)})";
                await using var result = await schema.ExecuteReaderAsync(ct);
                while (await result.ReadAsync(ct))
                {
                    if (physical.Count >= table.Columns.Length || result.GetInt64(6) != 0)
                        throw new InvalidDataException("Unexpected SQLite V8 column.");
                    physical.Add((result.GetString(1), result.GetString(2)));
                }
            }
            if (!physical.OrderBy(c => c.Name, StringComparer.Ordinal).SequenceEqual(table.Columns))
                throw new InvalidDataException("SQLite V8 columns do not match the digest model.");
            Field(1, Encoding.UTF8.GetBytes(table.Name));
            foreach (var column in table.Columns)
            {
                Field(2, Encoding.UTF8.GetBytes(column.Name));
                Field(9, Encoding.UTF8.GetBytes(column.Type));
            }
            await using var command = connection.CreateCommand();
            command.Transaction = tx;
            bool omit = excluded is not null && table.Name == Admissions;
            string filter = omit ? " WHERE NOT (" + Exact + ")" : "";
            command.CommandText = $"SELECT {string.Join(',', table.Columns.Select(c => Quote(c.Name)))} FROM {Quote(table.Name)}{filter} ORDER BY {string.Join(',', table.Keys.Select(k => Quote(k) + " COLLATE BINARY"))}";
            if (omit) BindCandidate(command);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                Field(3, []);
                for (int i = 0; i < table.Columns.Length; i++)
                {
                    if (reader.IsDBNull(i)) Field(4, []);
                    else if (reader.GetValue(i) is byte[] blob) Field(5, blob);
                    else if (reader.GetValue(i) is string text) Field(6, new UTF8Encoding(false, true).GetBytes(text));
                    else if (reader.GetValue(i) is long number)
                    {
                        byte[] encoded = new byte[8];
                        BinaryPrimitives.WriteInt64BigEndian(encoded, number);
                        Field(7, encoded);
                    }
                    else throw new InvalidDataException("An unsupported logical V8 SQLite field was encountered.");
                }
            }
            Field(8, []);
        }
        return Convert.ToHexString(hash.GetHashAndReset());

        void BindCandidate(SqliteCommand command)
        {
            var f = excluded!.Target.File;
            command.Parameters.AddWithValue("@deployment", f.DeploymentId);
            command.Parameters.AddWithValue("@volume", f.VolumeId);
            command.Parameters.AddWithValue("@file", f.FileId);
            command.Parameters.AddWithValue("@save", excluded.SaveId);
        }

        void Field(byte tag, ReadOnlySpan<byte> value)
        {
            bytes = checked(bytes + value.Length + 5L);
            if (bytes > MaxBytes) throw new InvalidDataException("The SQLite logical recovery cut exceeds its digest budget.");
            Span<byte> header = stackalloc byte[5];
            header[0] = tag;
            BinaryPrimitives.WriteInt32BigEndian(header[1..], value.Length);
            hash.AppendData(header); hash.AppendData(value);
        }

        static string Quote(string text) => "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
