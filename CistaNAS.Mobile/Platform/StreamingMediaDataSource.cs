using Android.Media;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Mobile.Platform;

/// <summary>MediaPlayerへ必要な範囲だけを供給する。Seekにも同じRAM／ネットワーク経路を使う。</summary>
internal sealed class StreamingMediaDataSource(ReadOnlyFileContent content, Action? readFailed = null) : MediaDataSource
{
    public override long Size => content.Length;
    public override int ReadAt(long position, byte[]? buffer, int offset, int size)
    {
        if (buffer is null) throw new Java.IO.IOException("読み取りバッファがありません。");
        try
        {
            int read = content.ReadAsync(position, buffer.AsMemory(offset, size)).AsTask().GetAwaiter().GetResult();
            return read == 0 && size > 0 ? -1 : read;
        }
        catch (Exception) when (content.Cancellation.IsCancellationRequested)
        {
            // Closing or replacing a viewer is intentional cancellation, not a decoder failure.
            // Do not dispatch Reset/Error against a native player which is being released.
            throw new Java.IO.IOException("表示が終了しました。");
        }
        catch (Exception)
        {
            // Some native decoders treat a failed read as EOF and do not send an
            // Error event. Notify our viewer explicitly before returning to JNI.
            readFailed?.Invoke();
            throw new Java.IO.IOException("ファイルを読み取れませんでした。");
        }
    }
    public override void Close() => content.Dispose();
}
