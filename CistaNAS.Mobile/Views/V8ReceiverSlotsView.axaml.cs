using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.VisualTree;
using Avalonia.Interactivity;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8ReceiverSlotsView : UserControl
{
    private Bitmap? _image;

    public V8ReceiverSlotsView()
    {
        InitializeComponent();
        PreviewImage.PropertyChanged += (_, args) =>
        {
            if (args.Property == IsVisibleProperty && !PreviewImage.IsVisible) ClearImage();
        };
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (DataContext is V8ReceiverSlotsViewModel model) model.ClearReceivedPreviewCommand.Execute(null);
        ClearImage();
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        ClearImage();
        base.OnDataContextChanged(e);
    }

    private void ClearImage()
    {
        if (PreviewImage is not null) PreviewImage.Source = null;
        _image?.Dispose();
        _image = null;
    }

    private async void OpenImageClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not V8ReceiverSlotsViewModel model) return;
        await model.OpenReceivedImagePreviewAsync(ImagePreviewDecoder.DecodeV8, decoded =>
        {
            if (!ReferenceEquals(DataContext, model) || !this.IsAttachedToVisualTree())
                throw new OperationCanceledException();
            ClearImage();
            _image = (Bitmap)decoded;
            PreviewImage.Source = _image;
        });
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
