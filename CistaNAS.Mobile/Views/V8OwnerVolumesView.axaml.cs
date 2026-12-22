using Android.App;
using Android.Provider;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8OwnerVolumesView : UserControl
{
    public V8OwnerVolumesView() => InitializeComponent();

    private async void PrepareFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8OwnerVolumesViewModel vm)
            await vm.PrepareFileAsync(PickFileAsync);
    }

    private async void PrepareReplacementClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8OwnerVolumesViewModel vm)
            await vm.PrepareReplacementAsync(PickFileAsync);
    }

    private async Task<V8OwnerVolumesViewModel.FileSource?> PickFileAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var picker = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (picker is not { CanOpen: true }) throw new NotSupportedException();
        var files = await picker.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "V8に追加するファイルを選択", AllowMultiple = false,
        });
        IStorageFile? retained = null;
        try
        {
            ct.ThrowIfCancellationRequested();
            if (files.Count != 1) return null;
            using var uri = Android.Net.Uri.Parse(files[0].Path.AbsoluteUri);
            if (uri?.Scheme != "content") throw new NotSupportedException();
            var resolver = Application.Context.ContentResolver ?? throw new InvalidOperationException();
            using var cursor = resolver.Query(uri, [IOpenableColumns.Size, IOpenableColumns.DisplayName], null, null, null);
            if (cursor?.MoveToFirst() != true) throw new NotSupportedException();
            int column = cursor.GetColumnIndex(IOpenableColumns.Size);
            if (column < 0 || cursor.IsNull(column)) throw new NotSupportedException();
            long length = cursor.GetLong(column);
            int nameColumn = cursor.GetColumnIndex(IOpenableColumns.DisplayName);
            if (nameColumn < 0 || cursor.IsNull(nameColumn)) throw new NotSupportedException();
            string displayName = cursor.GetString(nameColumn) ?? throw new NotSupportedException();
            ct.ThrowIfCancellationRequested();
            var stream = resolver.OpenInputStream(uri) ?? throw new IOException();
            retained = files[0];
            return new(stream, length, displayName, retained);
        }
        finally
        {
            foreach (var file in files)
                if (!ReferenceEquals(retained, file)) file.Dispose();
        }
    }
}
