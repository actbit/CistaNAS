using System.ComponentModel;
using Application = Android.App.Application;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CistaNAS.Client.Services;
using Android.Provider;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8OwnerVolumesView : UserControl
{
    public V8OwnerVolumesView() => InitializeComponent();

    private ImagePreviewDecoder.OwnedPreviewBitmap? _ownerImage;
    private V8OwnerVolumesViewModel? _imageModel;

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        BindImageModel(DataContext as V8OwnerVolumesViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        BindImageModel(null);
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        BindImageModel(this.IsAttachedToVisualTree() ? DataContext as V8OwnerVolumesViewModel : null);
        base.OnDataContextChanged(e);
    }

    private void BindImageModel(V8OwnerVolumesViewModel? model)
    {
        if (ReferenceEquals(_imageModel, model)) return;
        if (_imageModel is { } previous)
        {
            previous.PropertyChanged -= OnImageStateChanged;
            previous.ClearOwnerPreviewCommand.Execute(null);
        }
        ClearImage();
        _imageModel = model;
        if (model is not null) model.PropertyChanged += OnImageStateChanged;
    }

    private void OnImageStateChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(V8OwnerVolumesViewModel.HasOwnerImage)
            || sender is not V8OwnerVolumesViewModel model) return;
        void ClearIfCurrent()
        {
            if (ReferenceEquals(_imageModel, model) && !model.HasOwnerImage) ClearImage();
        }
        if (Dispatcher.UIThread.CheckAccess()) ClearIfCurrent();
        else Dispatcher.UIThread.Post(ClearIfCurrent);
    }

    private void ClearImage()
    {
        if (OwnerPreviewImage is not null)
            OwnerPreviewImage.Source = null;
        _ownerImage?.Dispose();
        _ownerImage = null;
    }

    private async void OpenOwnerImageClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not V8OwnerVolumesViewModel model) return;
        await model.OpenOwnerImagePreviewAsync(bytes => ImagePreviewDecoder.DecodeOwned(bytes, model.PreviewBudget, true, out _), decoded =>
        {
            if (!ReferenceEquals(_imageModel, model) || !this.IsAttachedToVisualTree())
                throw new OperationCanceledException();
            ClearImage();
            _ownerImage = (ImagePreviewDecoder.OwnedPreviewBitmap)decoded;
            OwnerPreviewImage.Source = _ownerImage.Bitmap;
        });
    }

    private async void PrepareFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8OwnerVolumesViewModel vm)
            await vm.PrepareFileAsync(PickFileAsync);
    }

    private async void PrepareFileInFolderClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8OwnerVolumesViewModel vm)
            await vm.PrepareFileInFolderAsync(PickFileAsync);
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
