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

        if (windows ? CreateHardLink(destination, temporary, IntPtr.Zero) : PosixLink(temporary, destination) == 0)
            return true;

        int error = Marshal.GetLastPInvokeError();
        if (windows ? error is 80 or 183 : error == 17) // FILE_EXISTS / ALREADY_EXISTS / EEXIST
            return false;

        throw new IOException("Cannot atomically publish immutable object on this filesystem.", new Win32Exception(error));
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string fileName, string existingFileName, IntPtr securityAttributes);

    [DllImport("libc", EntryPoint = "link", ExactSpelling = true, SetLastError = true)]
    private static extern int PosixLink([MarshalAs(UnmanagedType.LPUTF8Str)] string existingPath,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string newPath);
}
