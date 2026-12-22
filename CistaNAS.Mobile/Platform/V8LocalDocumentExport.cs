using Android.Content.PM;
using Android.Provider;
using AndroidUri = Android.Net.Uri;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using CistaNAS.Mobile.Core.Services;
using Result = CistaNAS.Mobile.Core.ViewModels.V8ReceiverSlotsViewModel.ReceivedExportResult;
using System.Security.Cryptography;

namespace CistaNAS.Mobile.Platform;

// Explicit user-selected local export. No temporary plaintext file or implicit preview cache.
internal static class V8LocalDocumentExport
{
    private const string LocalProvider = "com.android.externalstorage.documents";

    internal static async Task<Result> SaveAsync(TopLevel? topLevel, string name,
        Func<Task<ReadOnlyFileContent>> open, CancellationToken ct)
    {
        try { return await SaveLocalAsync(topLevel, name, open, ct); }
        catch (Exception ex) when (ex is Java.Lang.Exception or UnauthorizedAccessException) { return Result.Failed; }
    }

    private static async Task<Result> SaveLocalAsync(TopLevel? topLevel, string name,
        Func<Task<ReadOnlyFileContent>> open, CancellationToken ct)
    {
        if (topLevel?.StorageProvider is not { CanPickFolder: true } storage) return Result.Failed;
        var folders = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            AllowMultiple = false, Title = "新しいファイルを保存する端末内フォルダー"
        });
        using var folder = folders.Count == 1 ? folders[0] : null;
        if (folder is null) return Result.Cancelled;
        ct.ThrowIfCancellationRequested();
        if (folder.Path.Scheme != "content" || folder.Path.Host != LocalProvider) return Result.Failed;
        var context = Android.App.Application.Context;
        var provider = context.PackageManager?.ResolveContentProvider(LocalProvider, 0);
        if (provider?.PackageName != "com.android.externalstorage"
            || provider.ApplicationInfo is not { } info || (info.Flags & ApplicationInfoFlags.System) == 0)
            return Result.Failed;
        using var tree = AndroidUri.Parse(folder.Path.AbsoluteUri);
        if (tree is null || !DocumentsContract.IsTreeUri(tree)) return Result.Failed;
        var resolver = context.ContentResolver;
        if (resolver is null) return Result.Failed;

        // Authenticate the selected generation after the picker, and before creating anything.
        using var source = await open();
        ct.ThrowIfCancellationRequested();
        using var parent = DocumentsContract.BuildDocumentUriUsingTree(tree, DocumentsContract.GetTreeDocumentId(tree));
        if (parent is null) return Result.Failed;
        AndroidUri? created = null;
        byte[] bytes = new byte[ReadOnlyFileContent.MaxReadBytes];
        byte[]? expected = null, received = null;
        try
        {
            // Stock ExternalStorageProvider chooses a unique child and exclusively creates it.
            // Never open an arbitrary existing picker target and never use CreateFileAsync.
            created = DocumentsContract.CreateDocument(resolver, parent, source.MimeType, name);
            if (created is null) return Result.Failed;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, source.Cancellation);
            var cancel = linked.Token;
            using (var algorithm = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                await using (var output = resolver.OpenOutputStream(created, "w") ?? throw new IOException())
                {
                    long offset = 0;
                    while (offset < source.Length)
                    {
                        int n = await source.ReadAsync(offset, bytes, cancel);
                        if (n <= 0) throw new EndOfStreamException();
                        algorithm.AppendData(bytes, 0, n);
                        await output.WriteAsync(bytes.AsMemory(0, n), cancel);
                        offset += n;
                    }
                    await output.FlushAsync(cancel);
                }
                expected = algorithm.GetHashAndReset();
                long verified = 0;
                await using (var input = resolver.OpenInputStream(created) ?? throw new IOException())
                {
                    while (true)
                    {
                        int n = await input.ReadAsync(bytes.AsMemory(), cancel);
                        if (n == 0) break;
                        verified += n;
                        if (verified > source.Length) throw new InvalidDataException();
                        algorithm.AppendData(bytes, 0, n);
                    }
                }
                received = algorithm.GetHashAndReset();
                if (verified != source.Length || !CryptographicOperations.FixedTimeEquals(expected, received))
                    throw new InvalidDataException();
            }
            cancel.ThrowIfCancellationRequested();
            return Result.Saved;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or ArgumentException
            or UnauthorizedAccessException or Java.Lang.Exception or InvalidOperationException)
        {
            if (created is not null)
            {
                try { if (!DocumentsContract.DeleteDocument(resolver, created)) return Result.CleanupFailed; }
                catch (Exception) { return Result.CleanupFailed; }
            }
            return ex is OperationCanceledException ? Result.Cancelled : Result.Failed;
        }
        finally
        {
            created?.Dispose();
            CryptographicOperations.ZeroMemory(bytes);
            if (expected is not null) CryptographicOperations.ZeroMemory(expected);
            if (received is not null) CryptographicOperations.ZeroMemory(received);
        }
    }
}
