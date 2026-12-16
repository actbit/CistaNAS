namespace CistaNAS.Fuse.Tests;

// Native libfuse foreground loops install process-global signal handlers.
// Keep them serialized, even when the test runner uses parallel collections.
[CollectionDefinition("Linux kernel mounts", DisableParallelization = true)]
public sealed class LinuxKernelMountCollection;
