using System.Globalization;
using System.Text.Json;
using CistaNAS.Shared.Crypto.V8;
using Microsoft.Data.Sqlite;

namespace CistaNAS.Web.Services.V8;

// Explicit stopped local operator entry. No WebApplication, service listener, or authentication configuration.
internal static class V8StoppedIndexedStatusCommand
{
    internal const string Name = "--v8-inspect-stopped-indexed";
    private const string Drain = "--confirm-stopped-and-drained";
    private const string Details = "--details";
    private static readonly string[] Fields = ["--workspace", "--archived-prior", "--fresh-export",
        "--deployment", "--volume", "--epoch", "--current-revision", "--prior-revision",
        "--owner-id", "--owner-fingerprint"];

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is [Name, "--help"])
        {
            Console.WriteLine($"{Name} {string.Join(" ", Fields.Select(x => x + " <value>"))} {Drain} [{Details}]");
            return 0;
        }
        var input = new Dictionary<string, string>(StringComparer.Ordinal);
        bool drained = false, details = false;
        if (args.Length == 0 || args[0] != Name) return Refuse("InvalidArguments", 2);
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == Drain && !drained) { drained = true; continue; }
            if (args[i] == Details && !details) { details = true; continue; }
            string key = args[i];
            if (!Fields.Contains(key, StringComparer.Ordinal) || ++i >= args.Length
                || args[i].Length == 0 || args[i].StartsWith("--", StringComparison.Ordinal)
                || !input.TryAdd(key, args[i])) return Refuse("InvalidArguments", 2);
        }
        if (!drained) return Refuse("OperatorNotStoppedAndDrained", 3);
        if (input.Count != Fields.Length
            || !Guid.TryParseExact(input["--deployment"], "D", out var deployment) || deployment == Guid.Empty
            || !Guid.TryParseExact(input["--volume"], "D", out var volume) || volume == Guid.Empty
            || input["--epoch"] != "1"
            || !long.TryParse(input["--current-revision"], NumberStyles.None, CultureInfo.InvariantCulture, out var current)
            || !long.TryParse(input["--prior-revision"], NumberStyles.None, CultureInfo.InvariantCulture, out var prior)
            || prior < 0 || current < prior || current > V8PairedSnapshotVerifier.MaxReceipts
            || input["--owner-id"] is not { Length: > 0 and <= 256 } owner || owner.Any(char.IsControl)
            || input["--owner-fingerprint"] is not { Length: 64 } pin || !pin.All(Uri.IsHexDigit))
            return Refuse("InvalidArguments", 2);

        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler stop = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += stop;
        try
        {
            var inspection = await V8StoppedIndexedStatus.InspectAsync(
                input["--workspace"], input["--archived-prior"],
                new V8ExpectedSnapshot(deployment, volume, 1, current), new V8ExpectedSnapshot(deployment, volume, 1, prior),
                new V8SlotSignerPin(owner, pin.ToUpperInvariant()), operatorConfirmsStoppedAndDrained: true,
                ct: cancel.Token, freshNativeExportRoot: input["--fresh-export"], includeDescriptorCoordinates: details);
            if (inspection.Rows is not { } rows) return Refuse(inspection.Reason.ToString(), 3);

            if (details)
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    priorArchive = new { verified = true, catalogRevision = prior },
                    workingCatalogRevision = current,
                    operations = rows.Select(row => new
                    {
                        fileId = row.FileId, saveId = row.SaveId, state = row.Outcome.ToString(),
                        expectedGeneration = row.PriorGeneration, boundOrdinals = row.BoundOrdinals,
                        totalOrdinals = row.TotalOrdinals, completedGeneration = row.CompletedGeneration,
                        currentDescriptorGeneration = row.CurrentDescriptorGeneration, tombstoned = row.IsTombstoned,
                    }),
                }));
                return 0;
            }

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                active = rows.Count(x => x.Outcome == V8StoppedIndexedStatus.State.Active),
                deadlineElapsed = rows.Count(x => x.Outcome == V8StoppedIndexedStatus.State.DeadlineElapsed),
                expired = rows.Count(x => x.Outcome == V8StoppedIndexedStatus.State.Expired),
                completed = rows.Count(x => x.Outcome == V8StoppedIndexedStatus.State.Completed),
            }));
            return 0;
        }
        catch (OperationCanceledException) { return Refuse("Cancelled", 3); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or SqliteException
            or InvalidDataException or InvalidOperationException or ArgumentException or TimeoutException)
        {
            return Refuse("InspectionUnavailable", 3);
        }
        finally { Console.CancelKeyPress -= stop; }
    }

    private static int Refuse(string reason, int code)
    {
        Console.Error.WriteLine(reason);
        return code;
    }
}
