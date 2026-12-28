using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Data.Sqlite;

namespace CistaNAS.Web.Services.V8;

/// <summary>Explicit offline operator command for the bounded SQLite/local V8
/// volume set. Never opens an HTTP host, invokes a provider process or activates
/// a restore. The stopped/drained assertion is the trusted operator's, not a
/// process-wide or distributed lock.</summary>
internal static class V8StoppedBackupPairCommand
{
    internal const string Name = "--v8-backup-stopped-sqlite-pair";
    private const string Drain = "--confirm-stopped-and-drained";
    private const string RetainHistory = "--include-retained-delta-history";
    private static readonly string[] Fields = ["--database", "--objects-root", "--output", "--cuts-json"];
    private const string MaxCiphertext = "--max-ciphertext-bytes", VerifySeconds = "--verification-timeout-seconds";
    private const int MaxCutBytes = 16 * 1024;
    private sealed record CutWire(string? DeploymentId, string? VolumeId, int? KeyEpoch,
        long? CatalogRevision, string? OwnerId, string? OwnerFingerprint);
    private static readonly JsonSerializerOptions StrictWire = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 8, PropertyNameCaseInsensitive = false, AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, NumberHandling = JsonNumberHandling.Strict,
    };

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is [Name, "--help"])
        {
            Console.WriteLine($"{Name} {string.Join(" ", Fields.Select(x => x + " <absolute-path>"))} {Drain} [{RetainHistory}] [{MaxCiphertext} <bytes> {VerifySeconds} <seconds>]");
            Console.WriteLine("cuts-json: JSON array of deploymentId, volumeId, keyEpoch, catalogRevision, ownerId, ownerFingerprint. Supply every independently pinned volume.");
            return 0;
        }
        var input = new Dictionary<string, string>(StringComparer.Ordinal);
        bool drained = false, retainHistory = false;
        if (args.Length == 0 || args[0] != Name) return Refuse("InvalidArguments", 2);
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == Drain && !drained) { drained = true; continue; }
            if (args[i] == RetainHistory && !retainHistory) { retainHistory = true; continue; }
            string key = args[i];
            if ((!Fields.Contains(key, StringComparer.Ordinal) && key != MaxCiphertext && key != VerifySeconds) || ++i >= args.Length
                || args[i].Length == 0 || args[i].StartsWith("--", StringComparison.Ordinal)
                || !input.TryAdd(key, args[i])) return Refuse("InvalidArguments", 2);
        }
        if (!drained) return Refuse("OperatorNotStoppedAndDrained", 3);
        if (Fields.Any(f => !input.TryGetValue(f, out string? path) || !Path.IsPathFullyQualified(path)))
            return Refuse("InvalidArguments", 2);
        V8PairVerificationBudget budget = V8PairVerificationBudget.Default;
        if (input.ContainsKey(MaxCiphertext) || input.ContainsKey(VerifySeconds))
        {
            if (!input.TryGetValue(MaxCiphertext, out string? max) || !input.TryGetValue(VerifySeconds, out string? seconds)
                || !long.TryParse(max, NumberStyles.None, CultureInfo.InvariantCulture, out long bytes)
                || !int.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out int limit)
                || bytes <= 0 || bytes > (1L << 40) || limit is < 1 or > 86400)
                return Refuse("InvalidArguments", 2);
            budget = new(bytes, TimeSpan.FromSeconds(limit));
        }

        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler stop = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += stop;
        try
        {
            string database = Path.GetFullPath(input["--database"]);
            string objects = Path.GetFullPath(input["--objects-root"]);
            string output = Path.TrimEndingDirectorySeparator(Path.GetFullPath(input["--output"]));
            string cutsFile = Path.GetFullPath(input["--cuts-json"]);
            string? parent = Path.GetDirectoryName(output);
            if (!File.Exists(database) || !Directory.Exists(objects) || !File.Exists(cutsFile)
                || parent is null || !Directory.Exists(parent) || File.Exists(output) || Directory.Exists(output)
                || new FileInfo(output).LinkTarget is not null || new DirectoryInfo(output).LinkTarget is not null
                || !NoReparse(database) || !NoReparse(objects) || !NoReparse(cutsFile) || !NoReparse(parent))
                return Refuse("InvalidPaths", 2);
            var cuts = await ReadCutsAsync(cutsFile, cancel.Token);
            if (cuts is null) return Refuse("InvalidCuts", 2);
            var report = await V8QuiescedLocalPair.CopyManyAsync(database, objects, output, cuts, cancel.Token, budget, includeRetainedDeltaHistory: retainHistory);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                verified = true, volumes = report.Length, objects = report.Sum(r => r.Report.Objects),
                cuts = report.Select(r => new { r.Expected.DeploymentId, r.Expected.VolumeId, r.Expected.KeyEpoch,
                    r.Expected.CatalogRevision, r.Report.Files, r.Report.Objects, r.Report.CiphertextBytes }),
            }));
            return 0;
        }
        catch (OperationCanceledException) { return Refuse("Cancelled", 3); }
        catch (JsonException) { return Refuse("InvalidCuts", 2); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SqliteException
            or InvalidDataException or InvalidOperationException or ArgumentException or TimeoutException)
        {
            return Refuse("PairUnavailable", 3);
        }
        finally { Console.CancelKeyPress -= stop; }
    }

    internal static async Task<IReadOnlyList<V8QuiescedLocalPair.VolumeCut>?> ReadCutsAsync(string cutsFile, CancellationToken ct)
    {
        if (!Path.IsPathFullyQualified(cutsFile) || !File.Exists(cutsFile) || !NoReparse(cutsFile)) return null;
        byte[] buffer = new byte[MaxCutBytes + 1];
        int count;
        await using (var json = new FileStream(cutsFile, FileMode.Open, FileAccess.Read, FileShare.Read,
                         4096, FileOptions.Asynchronous | FileOptions.SequentialScan))
            count = await json.ReadAtLeastAsync(buffer.AsMemory(), buffer.Length, false, ct);
        if (count is < 1 or > MaxCutBytes) return null;
        var wire = JsonSerializer.Deserialize<CutWire[]>(buffer.AsSpan(0, count), StrictWire);
        if (wire is not { Length: >= 1 and <= V8QuiescedLocalPair.MaxPairedVolumes })
            return null;
        var cuts = new List<V8QuiescedLocalPair.VolumeCut>(wire.Length);
        foreach (var item in wire)
        {
            if (item is null || !Guid.TryParseExact(item.DeploymentId, "D", out var deployment) || deployment == Guid.Empty
                || !Guid.TryParseExact(item.VolumeId, "D", out var volume) || volume == Guid.Empty
                || item.KeyEpoch != 1 || item.CatalogRevision is not long revision
                || revision is < 0 or > V8PairedSnapshotVerifier.MaxReceipts
                || item.OwnerId is not { Length: > 0 and <= 256 } owner || owner.Any(char.IsControl)
                || item.OwnerFingerprint is not { Length: 64 } pin || !pin.All(Uri.IsHexDigit))
                return null;
            cuts.Add(new(new(deployment, volume, 1, revision), new(owner, pin.ToUpperInvariant())));
        }
        if (cuts.Select(c => (c.Expected.DeploymentId, c.Expected.VolumeId)).Distinct().Count() != cuts.Count)
            return null;
        return cuts;
    }

    private static bool NoReparse(string path)
    {
        for (string? current = path; current is not null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return false;
        return true;
    }

    private static int Refuse(string reason, int code)
    {
        Console.Error.WriteLine(reason);
        return code;
    }
}
