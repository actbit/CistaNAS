using System.ComponentModel;
using System.Runtime.InteropServices;

namespace CistaNAS.Web.Storage;

internal static class LocalImmutablePublication
{
    internal static bool Link(string temporary, string destination)
    {
        bool windows = OperatingSystem.IsWindows();
        if (!windows && !OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            throw new PlatformNotSupportedException();

        if (windows && (temporary.Length >= 248 || destination.Length >= 248))
        {
            // CreateHardLinkW has the legacy MAX_PATH limit in processes without
            // the manifest/OS opt-in. The complete temporary name adds a suffix
            // to the canonical destination, so both names must be represented
            // as extended absolute paths for the exact same hard-link operation.
            temporary = ExtendedWindowsPath(temporary);
            destination = ExtendedWindowsPath(destination);
        }
        if (windows ? CreateHardLink(destination, temporary, IntPtr.Zero) : PosixLink(temporary, destination) == 0)
            return true;

        int error = Marshal.GetLastPInvokeError();
        if (windows ? error is 80 or 183 : error == 17) // FILE_EXISTS / ALREADY_EXISTS / EEXIST
            return false;

        throw new IOException("Cannot atomically publish immutable object on this filesystem.", new Win32Exception(error));
    }

    private static string ExtendedWindowsPath(string path)
    {
        // ToFullPath already fences storage paths. Normalize before changing
        // representation; do not interpret a relative or device name as a new path.
        if (!Path.IsPathFullyQualified(path)) throw new IOException("An absolute immutable storage path is required.");
        string full = Path.GetFullPath(path);
        if (full.StartsWith(@"\\?\", StringComparison.Ordinal) || full.StartsWith(@"\\.\", StringComparison.Ordinal))
            return full;
        return full.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + full[2..] : @"\\?\" + full;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string fileName, string existingFileName, IntPtr securityAttributes);

    [DllImport("libc", EntryPoint = "link", ExactSpelling = true, SetLastError = true)]
    private static extern int PosixLink([MarshalAs(UnmanagedType.LPUTF8Str)] string existingPath,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string newPath);
}
