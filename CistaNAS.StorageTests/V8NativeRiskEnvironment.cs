using Xunit;

namespace CistaNAS.StorageTests;

// Qualification-only: select each child GUI mutation profile independently.
// A disabled profile must not clear a different enabled profile or inherit a
// stale value from the parent's environment.
internal static class V8NativeRiskEnvironment
{
    internal const string Prefix = "CISTANAS_QA_PG_GUI_RISK_";

    internal static void ConfigureMutationModes(IDictionary<string, string?> environment,
        bool conflict, bool moveSave, bool deleteSave, bool folderCreate)
    {
        Set("CONFLICT", conflict);
        Set("MOVE_SAVE", moveSave);
        Set("DELETE_SAVE", deleteSave);
        Set("FOLDER_CREATE", folderCreate);

        void Set(string suffix, bool enabled)
        {
            string name = Prefix + suffix;
            if (enabled)
                environment[name] = "1";
            else
                environment.Remove(name);
        }
    }
}

public sealed class V8NativeRiskEnvironmentTests
{
    [Theory]
    [InlineData("", false)]
    [InlineData("", true)]
    [InlineData("CONFLICT", false)]
    [InlineData("CONFLICT", true)]
    [InlineData("MOVE_SAVE", false)]
    [InlineData("MOVE_SAVE", true)]
    [InlineData("DELETE_SAVE", false)]
    [InlineData("DELETE_SAVE", true)]
    [InlineData("FOLDER_CREATE", false)]
    [InlineData("FOLDER_CREATE", true)]
    public void MutationProfileOnlySetsItsOwnFlagAndClearsInheritedModes(string selected, bool inherited)
    {
        string[] modes = ["CONFLICT", "MOVE_SAVE", "DELETE_SAVE", "FOLDER_CREATE"];
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (inherited)
            foreach (string mode in modes)
                environment[V8NativeRiskEnvironment.Prefix + mode] = "1";
        environment[V8NativeRiskEnvironment.Prefix + "RANDOM"] = "1";

        V8NativeRiskEnvironment.ConfigureMutationModes(environment,
            conflict: selected == "CONFLICT",
            moveSave: selected == "MOVE_SAVE",
            deleteSave: selected == "DELETE_SAVE",
            folderCreate: selected == "FOLDER_CREATE");

        foreach (string mode in modes)
        {
            string key = V8NativeRiskEnvironment.Prefix + mode;
            if (mode == selected)
                Assert.Equal("1", environment[key]);
            else
                Assert.False(environment.ContainsKey(key), $"Disabled mode {mode} was inherited.");
        }
        Assert.Equal("1", environment[V8NativeRiskEnvironment.Prefix + "RANDOM"]);
    }
}
