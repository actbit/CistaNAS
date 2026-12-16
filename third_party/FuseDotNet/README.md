# FuseDotNet 2.0.1 (local source)

Upstream: [LTRData/FuseDotNet, commit cbae83e17fad41d89d2572a788e9b9ad224e9743](https://github.com/LTRData/FuseDotNet/tree/cbae83e17fad41d89d2572a788e9b9ad224e9743).
The original MIT license is in [LICENSE.txt](LICENSE.txt); it is also copied to build and publish output.

The packaged wrapper discarded the third FUSE3 truncate callback argument.
This copy forwards the existing file handle through the optional
`IFuseTruncateWithFileInfo` interface. Implementations without the interface
still receive the original path-only call. CistaNAS builds it only for .NET 10,
pins tested dependencies, and does not publish a replacement NuGet package.

When updating, compare against the pinned source, preserve the license, and
check if upstream already forwards the handle. Before reverting to the
NuGet dependency, run Linux native FUSE and SMB3 creation, shorter overwrite,
and failed-save/old-hash regression tests. Verify ordinary desktop builds too.
