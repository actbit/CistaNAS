using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using CistaNAS.Client.ViewModels;
using CistaNAS.Client.Services;

namespace CistaNAS.Client.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
    }

    private MainViewModel? _viewerModel;

    protected override void OnDataContextChanged(EventArgs e)
    {
        if (_viewerModel is not null)
        {
            _viewerModel.ViewerOpened -= ShowFilePreview;
            _viewerModel.EndV8ReceiverSession();
        }
        _viewerModel = DataContext as MainViewModel;
        if (_viewerModel is not null) _viewerModel.ViewerOpened += ShowFilePreview;
        base.OnDataContextChanged(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        if (_viewerModel is not null)
        {
            _viewerModel.ViewerOpened -= ShowFilePreview;
            _viewerModel.EndV8ReceiverSession();
        }
        base.OnClosed(e);
    }

    private async void OpenPreviewSettings(object? sender, RoutedEventArgs e)
        => await new PreviewSettingsWindow().ShowDialog(this);

    private async void OpenV8FirstSetup(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel is not { } model || model.CurrentV8FirstSetupSession is not { } session) return;
        if (await new V8FirstSetupWindow(model, session).ShowDialog<bool>(this)
            && ReferenceEquals(model.CurrentV8FirstSetupSession, session))
            await model.LogoutCommand.ExecuteAsync(null);
    }

    private async void OpenV8Enrollment(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel is not { } model || model.CurrentV8EnrollmentSession is not { } session) return;
        await new V8EnrollmentWindow(model, session).ShowDialog(this);
    }

    private async void OpenV8OwnerVolumes(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel?.CurrentV8OwnerSession is not { } session || session.Lifetime.IsCancellationRequested) return;
        await new V8OwnerVolumesWindow(session).ShowDialog(this);
    }

    private async void OpenV8ReceiverSlots(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel?.CurrentV8ReceiverSession is not { } session) return;
        await new V8ReceiverSlotsWindow(session).ShowDialog(this);
    }

    private async void OpenV8ReceivedShares(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel?.CurrentV8ReceiverSession is not { } session) return;
        await new V8ReceivedSharesWindow(session).ShowDialog(this);
    }

    private async void OpenV8PasswordVault(object? sender, RoutedEventArgs e)
    {
        if (_viewerModel?.CurrentV8VaultSession is not { } session) return;
        await new V8PasswordVaultWindow(session).ShowDialog(this);
    }

    private void OpenViewer(object? sender, RoutedEventArgs e) => _viewerModel?.ShowViewer();

    private void ShowFilePreview(string volume, RemoteFilePreviewService source)
    {
        if (_viewerModel is not MainViewModel vm) { source.Dispose(); return; }
        var viewer = new FilePreviewWindow
        {
            Title = $"CistaNAS Viewer — {volume}",
            DataContext = new FilePreviewViewModel(source)
        };
        void CloseViewer(string? name) { if (name is null || name == volume) viewer.Close(); }
        void CloseWithOwner(object? _, EventArgs __) => viewer.Close();
        vm.ViewerClosing += CloseViewer;
        Closed += CloseWithOwner;
        viewer.Closed += (_, _) => { vm.ViewerClosing -= CloseViewer; Closed -= CloseWithOwner; };
        viewer.Show(this);
    }

    private void VolumeList_DoubleTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainViewModel vm && vm.SelectedVolume is not null)
        {
            if (!vm.CanMountDrives)
                vm.ShowViewer();
            else if (vm.SelectedVolume.IsMounted)
                vm.UnmountCommand.Execute(null);
            else
                vm.ShowMountCommand.Execute(null);
        }
    }

    private void CloseMountDialog(object? sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
            vm.ShowMountDialog = false;
    }

    private void CloseShareDialog(object? sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
            vm.ShowShareDialog = false;
    }
}
