using Avalonia.Controls;
using Avalonia.Interactivity;
using CistaNAS.Client.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Mobile.Views;

public partial class V8ReceiverSlotsView : UserControl
{
    public V8ReceiverSlotsView() => InitializeComponent();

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
