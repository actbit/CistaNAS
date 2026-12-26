using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace CistaNAS.Web.Services.V8;

/// <summary>Offline-only, explicit local V8 writer pair preparation and active-claim
/// recovery rebinding. Never starts a host, stops external processes, clears a
/// source claim, changes any object reference, or removes retained data.</summary>
internal static class V8LocalWriterOperatorCommand
{
    internal const string Prepare = "--v8-prepare-stopped-local-writer";
    internal const string Inspect = "--v8-inspect-stopped-local-writer";
    internal const string Rebind = "--v8-rebind-stopped-local-writer";
    private const string Stop = "--confirm-all-writers-stopped", Retain = "--confirm-source-retained";
    private const string MaxCiphertext = "--max-ciphertext-bytes", VerifySeconds = "--verification-timeout-seconds";
    internal static bool IsCommand(string arg) => arg is Prepare or Inspect or Rebind;

    internal static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || !IsCommand(args[0])) return Refuse("InvalidArguments", 2);
        string action = args[0];
        string[] required = action == Inspect ? ["--workspace"] : action == Prepare
            ? ["--retained-pair", "--candidate-pair", "--cuts-json"]
            : ["--retained-pair", "--candidate-pair", "--cuts-json", "--expected-writer-id", "--expected-revision"];
        if (args is [_, "--help"])
        {
            Console.WriteLine($"{action} {string.Join(" ", required.Select(f => f + " <value>"))} {Stop}" +
                (action == Inspect ? "" : $" {Retain} [{MaxCiphertext} <bytes> {VerifySeconds} <seconds>]"));
            Console.WriteLine("Rebind requires an exact active-but-externally-stopped matching source claim; the source stays retained and blocked.");
            return 0;
        }
        var input = new Dictionary<string, string>(StringComparer.Ordinal);
        bool stopped = false, retained = false;
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == Stop && !stopped) { stopped = true; continue; }
            if (args[i] == Retain && !retained && action != Inspect) { retained = true; continue; }
            string key = args[i];
            if ((!required.Contains(key, StringComparer.Ordinal) && !(action != Inspect && (key is MaxCiphertext or VerifySeconds)))
                || ++i >= args.Length || args[i].Length == 0 || args[i].StartsWith("--", StringComparison.Ordinal)
                || !input.TryAdd(key, args[i])) return Refuse("InvalidArguments", 2);
        }
        if (!stopped || action != Inspect && !retained) return Refuse("OperatorStopOrRetentionNotConfirmed", 3);
        if (required.Any(key => !input.ContainsKey(key)) || required.Where(k => k is not ("--expected-writer-id" or "--expected-revision"))
            .Any(key => !Path.IsPathFullyQualified(input[key]))) return Refuse("InvalidArguments", 2);
        Guid writer = Guid.Empty, revision = Guid.Empty;
        if (action == Rebind && (!Guid.TryParseExact(input["--expected-writer-id"], "D", out writer) || writer == Guid.Empty
            || !Guid.TryParseExact(input["--expected-revision"], "D", out revision) || revision == Guid.Empty))
            return Refuse("InvalidArguments", 2);
        var budget = V8PairVerificationBudget.Default;
        if (input.ContainsKey(MaxCiphertext) || input.ContainsKey(VerifySeconds))
        {
            if (!input.TryGetValue(MaxCiphertext, out string? max) || !input.TryGetValue(VerifySeconds, out string? seconds)
                || !long.TryParse(max, NumberStyles.None, CultureInfo.InvariantCulture, out long bytes)
                || !int.TryParse(seconds, NumberStyles.None, CultureInfo.InvariantCulture, out int limit)
                || bytes <= 0 || bytes > (1L << 40) || limit is < 1 or > 86400) return Refuse("InvalidArguments", 2);
            budget = new(bytes, TimeSpan.FromSeconds(limit));
        }
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += handler;
        try
        {
            if (action == Inspect)
            {
                var state = await V8LocalWriterAdmission.InspectStoppedAsync(input["--workspace"], true, cancel.Token);
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    deploymentId = state.DatabaseAdmission.DeploymentId, writerId = state.DatabaseAdmission.WriterId,
                    revision = state.DatabaseAdmission.Revision, storageMatches = state.StorageMatches,
                }));
                return state.StorageMatches ? 0 : 3;
            }
            var cuts = await V8StoppedBackupPairCommand.ReadCutsAsync(input["--cuts-json"], cancel.Token);
            if (cuts is null) return Refuse("InvalidCuts", 2);
            if (action == Prepare)
                await V8LocalWriterAdmission.PrepareStoppedAsync(input["--retained-pair"], input["--candidate-pair"], cuts,
                    true, budget, cancel.Token);
            else
                await V8LocalWriterAdmission.RebindStoppedCandidateAsync(input["--retained-pair"], input["--candidate-pair"], cuts,
                    writer, revision, true, budget, cancel.Token);
            Console.WriteLine(JsonSerializer.Serialize(new { prepared = true, recovered = action == Rebind, volumes = cuts.Count,
                ordinaryWriterStarted = false, retainedSourceUnchanged = true }));
            return 0;
        }
        catch (JsonException) { return Refuse("InvalidCuts", 2); }
        catch (OperationCanceledException) { return Refuse("Cancelled", 3); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SqliteException or InvalidDataException
            or InvalidOperationException or ArgumentException or TimeoutException)
        { return Refuse("PairUnavailableOrUncertain", 3); }
        finally { Console.CancelKeyPress -= handler; }
    }
    private static int Refuse(string reason, int code) { Console.Error.WriteLine(reason); return code; }
}
