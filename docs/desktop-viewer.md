# Desktop viewer on Linux and macOS

The desktop app can be built in viewer-only mode. Sign in, select a volume, and
choose **アプリ内で閲覧** (“View in app”). This mode has no local drive-mount
controls or Dokan dependency. Encrypted volumes still require the normal server
access check and unlock. Files are read through the API, not through a filesystem
mount. Versioned range reads require a server build that supplies a strong
ETag; if a file changes while it is open, reopen it to read the new version.
New local mounts on Linux and macOS are out of scope; the Windows
Dokan build is unchanged.

## Install the video runtime

- **Linux:** use an X11 session or XWayland. Install the distribution's LibVLC 3
  libraries and playback plugins, for example on Debian/Ubuntu:
  `sudo apt install libvlc-dev vlc-plugin-base vlc-plugin-video-output`.
- **macOS:** install VLC 3 as `/Applications/VLC.app`. Use a VLC build compatible
  with the architecture of the viewer process. The viewer loads the library
  inside the application bundle; it does not launch the VLC app.

.NET 10 is required to run the framework-dependent builds. To run from source:

```sh
dotnet run --project CistaNAS.Client.Viewer
```

To publish, set the matching runtime identifier (e.g. `linux-x64` for x64 Linux or
`osx-arm64` for Apple Silicon):

```sh
dotnet publish CistaNAS.Client.Viewer -c Release -r osx-arm64 \
  --self-contained false -o out/viewer
```

Run `out/viewer/CistaNAS.Client` from a desktop session. The CI workflow tests
Linux x64 and Apple Silicon macOS, and uploads tar archives of these
framework-dependent builds. This is not a signed installer or app bundle.

Video uses the same seekable preview stream and RAM buffers as Windows. The
viewer does not create a decrypted media file or disk cache. The
[preview formats and limits](windows-preview.md) apply, subject to the installed
LibVLC decoders. CI checks that actual frames decode from FFmpeg-generated MP4
and WebM samples without mounting a volume. The Apple Silicon job also
opens the actual preview window, serves a synthetic H.264/AAC clip through
in-memory HTTP ranges, and checks native view attachment, decoded video
frames, audio decoding, pause, seek, resume, and closing. Hosted macOS uses
`--software-video` to receive the frames in memory rather than exercise VLC's
OpenGL output. Run the smoke project with a fixture path and without that flag
on a Mac desktop to check the normal video output. CI does not test the
physical display, speakers, or a real server.

Run the viewer regression tests (with VLC installed as above) using
`dotnet test CistaNAS.Viewer.Tests/CistaNAS.Viewer.Tests.csproj`.
