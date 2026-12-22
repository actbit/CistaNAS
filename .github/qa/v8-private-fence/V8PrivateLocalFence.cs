using System.Runtime.InteropServices;
using System.Text.Json;

namespace CistaNAS.Web.Configuration;

// Private rehearsed lifecycle dependency. The existing Program's production option surface is untouched.
internal static class V8PrivateLocalFence
{
    internal sealed record Scope(Guid DeploymentId, string DbFile, string ObjectRoot, string ExpectedStorageIdentity);
    internal static Scope ReadScope(string path)
    {
        CheckRegularPath(path);
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length is < 2 or > 2048) throw new InvalidOperationException("V8_QUALIFIER_IDENTITY");
        var parsed = JsonSerializer.Deserialize<Scope>(bytes, new JsonSerializerOptions(JsonSerializerDefaults.Web)
        { AllowDuplicateProperties = false, UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow });
        return parsed ?? throw new InvalidOperationException("V8_QUALIFIER_IDENTITY");
    }

    internal static IDisposable Acquire(string root)
    {
        if (!OperatingSystem.IsLinux() || !Path.IsPathFullyQualified(root)
            || Path.GetFullPath(root) != root
            || (File.GetUnixFileMode(root) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidOperationException("V8_QUALIFIER_PRIVATE_LOCAL_ROOT");
        for (DirectoryInfo? d = new(root); d is not null; d = d.Parent)
            if ((File.GetAttributes(d.FullName) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new InvalidOperationException("V8_QUALIFIER_PRIVATE_LOCAL_ROOT");
        string lockFile = Path.Combine(root, ".v8-private-process-fence");
        CheckRegularPath(lockFile);
        FileStream? stream = null;
        try
        {
            // Never create, unlink or replace the inode while participants may be running.
            // FileShare.None is exercised cross-process on the hosted supported filesystem.
            stream = new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            if (stream.Length != 0)
                throw new InvalidOperationException("V8_QUALIFIER_PRIVATE_LOCK_SHAPE");
            return stream;
        }
        catch (IOException)
        { stream?.Dispose(); throw new InvalidOperationException("V8_QUALIFIER_LOCAL_FENCE_UNAVAILABLE"); }
        catch
        { stream?.Dispose(); throw; }
    }

    private static void CheckRegularPath(string path)
    {
        if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidOperationException("V8_QUALIFIER_PRIVATE_FILE");
    }
}
