using Android.App;
using Android.Provider;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class FileBrowserView : UserControl
{
    public FileBrowserView() => InitializeComponent();

    private async void UploadClicked(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not FileBrowserViewModel browser) return;
        await browser.PickAndUploadAsync(PickFileAsync);
    }

    private async Task<FileBrowserViewModel.UploadSource?> PickFileAsync()
    {
        var picker = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (picker is not { CanOpen: true })
            throw new InvalidOperationException("Android のファイル選択を開けません。");

        var files = await picker.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "アップロードするファイルを選択",
            AllowMultiple = false,
        });
        if (files.Count == 0) return null;
        using var file = files[0];
        using var uri = Android.Net.Uri.Parse(file.Path.AbsoluteUri);
        if (uri?.Scheme != "content")
            throw new InvalidOperationException("このファイル提供元の読み込み方法には対応していません。");
        // The URI is scoped to this picker result. Recreate it when the stream is opened;
        // no bookmark or persistent grant is requested, and no local file is created.
        string contentUri = uri.ToString()!;
        var resolver = Application.Context.ContentResolver
            ?? throw new InvalidOperationException("Android のファイル提供元に接続できません。");
        long? length = null;
        using (var cursor = resolver.Query(uri, [IOpenableColumns.Size], null, null, null))
        {
            if (cursor?.MoveToFirst() == true && cursor.GetColumnIndex(IOpenableColumns.Size) is int column
                && column >= 0 && !cursor.IsNull(column))
                length = cursor.GetLong(column);
        }
        return new(file.Name, length, () =>
        {
            using var inputUri = Android.Net.Uri.Parse(contentUri)!;
            return resolver.OpenInputStream(inputUri)
                ?? throw new IOException("アップロード元のファイルを開けません。");
        });
    }
}
