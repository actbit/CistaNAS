using CistaNAS.Mobile.Core.Services;
using CistaNAS.Mobile.Core.ViewModels;

namespace CistaNAS.Tests;

public sealed class MobileV8ReceiverSlotsViewModelTests
{
    [Fact]
    public async Task DisabledSessionNeverOffersOrExecutesReceiverSlotOperations()
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        app.Session.ConfigureServer("http://nas.example.test");
        app.Session.SetToken("synthetic-token");
        var vm = new V8ReceiverSlotsViewModel(app);
        app.Navigation.NavigateToRoot(vm);

        Assert.False(vm.Available);
        Assert.False(vm.IsBound);
        vm.SlotPassphrase = vm.SlotConfirmation = "synthetic slot";
        vm.CommunicationPassphrase = "synthetic communication";
        await vm.CreateSlotCommand.ExecuteAsync(null);
        await vm.RefreshCommand.ExecuteAsync(null);
        await vm.RetryCommand.ExecuteAsync(null);
        Assert.Empty(vm.Slots);
        Assert.False(vm.HasDraft);
        Assert.Null(vm.Error);

        app.Navigation.NavigateToRoot(new ConnectViewModel(app));
        Assert.Empty(vm.SlotPassphrase);
        Assert.Empty(vm.SlotConfirmation);
        Assert.Empty(vm.CommunicationPassphrase);
    }

    [Fact]
    public void BusyOrNotBoundControlsDoNotChangeOwnerListAndLeavingClearsInput()
    {
        using var app = new AppServices(new MemorySecureKeyStore(), new MemoryAppSettings(), new RecordingFileViewer());
        var vm = new V8ReceiverSlotsViewModel(app)
        {
            OwnerCard = "unverified sample",
            OwnerAccount = "synthetic account",
            OwnerFingerprint = new string('0', 64),
            SelfAccount = "synthetic self",
            SelfDeployment = Guid.NewGuid().ToString(),
            SelfFingerprint = new string('1', 64),
        };
        vm.ConfirmOwnerCommand.Execute(null);
        Assert.Empty(vm.Owners);
        vm.OnNavigatedFrom();
        Assert.Empty(vm.OwnerCard);
        Assert.Empty(vm.OwnerAccount);
        Assert.Empty(vm.OwnerFingerprint);
        Assert.Empty(vm.SelfAccount);
        Assert.Empty(vm.SelfDeployment);
        Assert.Empty(vm.SelfFingerprint);
    }
}
