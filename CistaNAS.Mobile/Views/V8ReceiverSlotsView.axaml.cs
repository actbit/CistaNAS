using System.ComponentModel;
using Avalonia;
using Avalonia.Threading;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.VisualTree;
using Avalonia.Interactivity;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8ReceiverSlotsView : UserControl
{
    private ImagePreviewDecoder.OwnedPreviewBitmap? _image;
    private V8ReceiverSlotsViewModel? _imageModel;

    public V8ReceiverSlotsView() => InitializeComponent();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        BindImageModel(DataContext as V8ReceiverSlotsViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        BindImageModel(null);
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        BindImageModel(this.IsAttachedToVisualTree() ? DataContext as V8ReceiverSlotsViewModel : null);
        base.OnDataContextChanged(e);
    }

    private void BindImageModel(V8ReceiverSlotsViewModel? model)
    {
        if (ReferenceEquals(_imageModel, model)) return;
        if (_imageModel is { } previous)
        {
            previous.PropertyChanged -= OnImageStateChanged;
            previous.ClearReceivedPreviewCommand.Execute(null);
        }
        ClearImage();
        _imageModel = model;
        if (model is not null) model.PropertyChanged += OnImageStateChanged;
    }

    private void OnImageStateChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(V8ReceiverSlotsViewModel.HasReceivedImage)
            || sender is not V8ReceiverSlotsViewModel model) return;
        void ClearIfCurrent()
        {
            if (ReferenceEquals(_imageModel, model) && !model.HasReceivedImage) ClearImage();
        }
        if (Dispatcher.UIThread.CheckAccess()) ClearIfCurrent();
        else Dispatcher.UIThread.Post(ClearIfCurrent);
    }

    private void ClearImage()
    {
        if (PreviewImage is not null)
        {
            PreviewImage.IsVisible = false;
            PreviewImage.Source = null;
        }
        _image?.Dispose();
        _image = null;
    }

    private async void OpenImageClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not V8ReceiverSlotsViewModel model) return;
        await model.OpenReceivedImagePreviewAsync(bytes => ImagePreviewDecoder.DecodeOwned(bytes, model.PreviewBudget, true, out _), decoded =>
        {
            if (!ReferenceEquals(_imageModel, model) || !this.IsAttachedToVisualTree())
                throw new OperationCanceledException();
            ClearImage();
            _image = (ImagePreviewDecoder.OwnedPreviewBitmap)decoded;
            PreviewImage.Source = _image.Bitmap;
            PreviewImage.IsVisible = true;
        });
    }

    private async void ExportNamedFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8ReceiverSlotsViewModel model)
            await model.ExportNamedReceivedFileAsync((name, open, ct) =>
                CistaNAS.Mobile.Platform.V8LocalDocumentExport.SaveAsync(TopLevel.GetTopLevel(this), name, open, ct));
    }

    private async void OpenPdfClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not V8ReceiverSlotsViewModel model) return;
        if (!OperatingSystem.IsAndroidVersionAtLeast(26))
        {
            model.ClearReceivedPreviewCommand.Execute(null);
            model.ReceivedPreviewStatus = "アプリ内PDF表示にはAndroid 8以降が必要です。";
            return;
        }
        await model.OpenReceivedPdfAsync();
    }

    private async void ExportQrClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8ReceiverSlotsViewModel model)
            await model.ShareOwnPublicCardAsync((card, ct) => V8ContactQrFiles.ExportAsync(this, card, ct),
                "署名指紋 QR を保存しました。");
    }

    private async void CopyQrCardClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8ReceiverSlotsViewModel model)
            await model.ShareOwnPublicCardAsync((card, ct) => V8ContactQrFiles.CopyCardAsync(this, card, ct),
                "公開カードだけをコピーしました。");
    }

    private async void ImportQrClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is V8ReceiverSlotsViewModel model)
            await model.ImportOwnerQrAsync(ct => V8ContactQrFiles.ImportAsync(this, ct));
    }
}
