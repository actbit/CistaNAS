using LTRData.Extensions.Native.Memory;

namespace FuseDotNet;

/// <summary>FUSE3 supplies the file info for ftruncate and a null ref for path-only truncate.</summary>
public interface IFuseTruncateWithFileInfo
{
    PosixResult Truncate(ReadOnlyNativeMemory<byte> path, long size, ref FuseFileInfo fileInfo);
}
