using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;
using CistaNAS.Shared.Crypto.V8;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CistaNAS.Mobile.Core.ViewModels;

public sealed partial class V8ReceiverSlotsViewModel : SessionViewModelBase
{
    private readonly AppServices app;
    private readonly Func<V8EnrollmentSession?> _openScope;

    public V8ReceiverSlotsViewModel(AppServices app) : this(app, app.Session.OpenV8EnrollmentSession) { }

    internal V8ReceiverSlotsViewModel(AppServices app, Func<V8EnrollmentSession?> openScope)
        => (this.app, _openScope) = (app, openScope);

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonSerializerOptions ContactJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 8,
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };

    private V8EnrollmentSession? _scope;
    private V8OwnSigningIdentity? _identity;
    private V8ReceiverSlotWorkspace? _workspace;
    private V8PreparedReceiverSlot? _draft;
    private Guid _editSlotId;
    private int _editGeneration;
    private byte[]? _editDigest;
    private bool _editWasActive;
    private CancellationTokenRegistration _scopeEnded;
    private int _offset;
    private int? _nextOffset;

    public override string Title => "V8 受け取りスロット";
    public ObservableCollection<V8VerifiedSlotOwner> Owners { get; } = [];
    public ObservableCollection<V8ReceiverSlotSummary> Slots { get; } = [];
    [ObservableProperty] private bool _available;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanCreateSlot))] private bool _isReadOnly;
    public bool CanCreateSlot => !IsReadOnly && !HasDraft;
    [ObservableProperty] private bool _canUseVault;
    [ObservableProperty] private bool _canEditUnusedSlots;
    [ObservableProperty] private bool _isEditingSlot;
    [ObservableProperty] private string _editSummary = "";
    [ObservableProperty] private bool _isBound;
    [ObservableProperty] private bool _slotListReady;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanCreateSlot))] private bool _hasDraft;
    [ObservableProperty] private bool _hasNextPage;
    [ObservableProperty] private string _serverAddress = "";
    [ObservableProperty] private string _selfDeployment = "";
    [ObservableProperty] private string _selfAccount = "";
    [ObservableProperty] private string _selfFingerprint = "";
    [ObservableProperty] private string _ownerCard = "";
    [ObservableProperty] private string _ownerAccount = "";
    [ObservableProperty] private string _ownerFingerprint = "";
    [ObservableProperty] private string _maxVolumes = "1";
    [ObservableProperty] private string _slotPassphrase = "";
    [ObservableProperty] private string _slotConfirmation = "";
    [ObservableProperty] private string _communicationPassphrase = "";
    [ObservableProperty] private string _vaultPassphrase = "";
    [ObservableProperty] private string _status = "";

    public override async void OnNavigatedTo()
    {
        base.OnNavigatedTo();
        await RunSessionBusyAsync(async () =>
        {
            using var operation = BeginOperation(app, CancellationToken.None);
            if (_openScope() is not { } scope)
                return;
            _scope = scope;
            var ui = SynchronizationContext.Current;
            _scopeEnded = scope.Cancellation.Register(() =>
            {
                void ClearIfCurrent()
                {
                    if (ReferenceEquals(_scope, scope)) ClearInputs();
                }

                if (ui is not null) ui.Post(_ => ClearIfCurrent(), null);
                else ClearIfCurrent();
            });
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
            var state = await scope.Client.GetOwnAsync(stop.Token);
            bool available = state?.Enrollment is not null
                && await scope.Client.IsReceiverSlotManagementAvailableAsync(state, stop.Token);
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                _identity = available ? state : null;
                Available = available;
                IsReadOnly = !scope.Client.CanWriteExistingVolumeControlPlane;
                CanUseVault = scope.Client.CanUsePasswordVault;
                ServerAddress = scope.Origin.GetLeftPart(UriPartial.Authority);
                if (!available) Status = "この接続先では受け取りスロットを管理できません。";
            });
        });
    }

    [RelayCommand]
    private Task ConfirmSelfAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (_scope is not { } scope || _identity is not { } identity || IsBound) return;
        if (!Guid.TryParseExact(SelfDeployment.Trim(), "D", out var deployment))
            throw new ArgumentException("確認済みのデプロイメント ID を入力してください。");
        using var operation = BeginOperation(app, ct);
        scope.EnsureCurrent();
        operation.Commit(() =>
        {
            var pin = new V8SlotSignerPin(SelfAccount.Trim(), SelfFingerprint.Trim());
            _workspace = new V8ReceiverSlotWorkspace(scope.Client, identity, deployment, pin, scope.Cancellation);
            _discovery = new V8RecipientDiscoveryModel(scope.Client, identity, deployment, pin, scope.Cancellation);
            IsBound = true;
            SelfDeployment = SelfAccount = SelfFingerprint = "";
        });
        await LoadPageAsync(0, ct);
    });

    [RelayCommand]
    private Task ConfirmOwnerAsync() => RunSessionBusyAsync(() =>
    {
        if (_scope is not { } scope || _identity is not { } identity || !IsBound || HasDraft)
            return Task.CompletedTask;
        scope.EnsureCurrent();
        if (Owners.Count >= 64) throw new InvalidOperationException("所有者は64人まで登録できます。");
        if (OwnerCard.Length is 0 or > 16000) throw new ArgumentException("公開連絡先カードを入力してください。");
        V8ContactIdentityCard? card = JsonSerializer.Deserialize<V8ContactIdentityCard>(OwnerCard, ContactJson);
        var owner = _ownerQr is { } qr ? qr.ConfirmCard(card, identity.DeploymentId)
            : V8VerifiedSlotOwner.Confirm(card, identity.DeploymentId, OwnerAccount.Trim(), OwnerFingerprint.Trim());
        if (Owners.Any(entry => entry.OwnerId == owner.OwnerId))
            throw new InvalidOperationException("この所有者はすでに確認済みです。");
        scope.EnsureCurrent();
        Owners.Add(owner);
        ClearOwnerQr();
        OwnerCard = OwnerAccount = OwnerFingerprint = "";
        return Task.CompletedTask;
    });

    [RelayCommand]
    private void RemoveOwner(V8VerifiedSlotOwner owner)
    {
        if (!IsBusy && !HasDraft && _scope?.IsCurrent == true) Owners.Remove(owner);
    }

    [RelayCommand]
    private Task CreateSlotAsync(CancellationToken ct) => CreateSlotCoreAsync(false, ct);

    [RelayCommand]
    private Task CreateSlotWithVaultAsync(CancellationToken ct) => CreateSlotCoreAsync(true, ct);

    private Task CreateSlotCoreAsync(bool useVault, CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (IsEditingSlot || IsReadOnly || useVault && !CanUseVault || _scope is not { } scope || _workspace is not { } workspace || HasDraft) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        string slot = SlotPassphrase, signingInput = useVault ? VaultPassphrase : CommunicationPassphrase;
        bool matches = string.Equals(slot, SlotConfirmation, StringComparison.Ordinal);
        SlotPassphrase = SlotConfirmation = CommunicationPassphrase = VaultPassphrase = "";
        if (!matches || string.IsNullOrWhiteSpace(slot) || string.IsNullOrWhiteSpace(signingInput)
            || (!useVault && string.Equals(slot, signingInput, StringComparison.Ordinal)))
            throw new ArgumentException("受け取り用と通信用には別のパスワードを使い、受け取り用は同じものを2回入力してください。");
        if (!int.TryParse(MaxVolumes, NumberStyles.None, CultureInfo.InvariantCulture, out int maximum)
            || maximum is < 1 or > 1024 || Owners.Count == 0)
            throw new ArgumentException("確認済み所有者と、1〜1024のボリューム上限を指定してください。");
        var owners = Owners.ToArray();
        V8PreparedReceiverSlot draft;
        byte[]? slotBytes = null, signingInputBytes = null;
        try
        {
            stop.Token.ThrowIfCancellationRequested();
            slotBytes = StrictUtf8.GetBytes(slot);
            signingInputBytes = StrictUtf8.GetBytes(signingInput);
            draft = useVault
                ? await workspace.PrepareCreateWithVaultAsync(owners, maximum, slotBytes, signingInputBytes, stop.Token)
                : await Task.Run(() => workspace.PrepareCreate(owners, maximum, slotBytes, signingInputBytes, stop.Token), stop.Token);
        }
        catch (Exception e) when (useVault && e is (V8SlotVaultUnavailableException or CryptographicException))
        {
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                Status = "保管庫の設定、パスフレーズと登録済みの通信用項目を確認してください。";
            });
            return;
        }
        finally
        {
            if (slotBytes is not null) CryptographicOperations.ZeroMemory(slotBytes);
            if (signingInputBytes is not null) CryptographicOperations.ZeroMemory(signingInputBytes);
        }
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            _draft = draft;
            HasDraft = true;
            Status = $"登録を確認できない場合、同じスロット ID {draft.SlotId:D} で再試行できます。";
        });
        await SubmitAsync(ct);
    });

    [RelayCommand]
    private Task RetryAsync(CancellationToken ct) => RunSessionBusyAsync(() => SubmitAsync(ct));

    private async Task SubmitAsync(CancellationToken ct)
    {
        if (_scope is not { } scope || _workspace is not { } workspace || _draft is not { } draft) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        V8ReceiverSlotCreation outcome;
        try { outcome = await workspace.SubmitAsync(draft, stop.Token); }
        catch (V8SlotVaultUnavailableException)
        {
            operation.Commit(() =>
            {
                scope.EnsureCurrent();
                _draft = null;
                HasDraft = false;
                Status = "保管庫の利用設定が変わりました。スロット一覧を更新して確認してください。";
            });
            return;
        }
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            _draft = null;
            HasDraft = false;
            Status = outcome switch
            {
                V8ReceiverSlotCreation.Created => $"受け取りスロットを登録しました: {draft.SlotId:D}",
                V8ReceiverSlotCreation.AlreadyRegistered => $"この ID はすでに登録されています。一覧で確認してください: {draft.SlotId:D}",
                _ => "このログインでは署名 ID を利用できません。",
            };
        });
    }

    [RelayCommand]
    private Task BeginSlotEditAsync(V8ReceiverSlotSummary? selected, CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (selected is null || IsReadOnly || HasDraft || IsEditingSlot || !CanEditUnusedSlots
            || !Slots.Contains(selected)
            || _scope is not { } scope || _workspace is not { } workspace || !workspace.CanEditUnusedSlots) return;
        if (!workspace.CanEditSlot(selected)) { Status = "このサーバーは添付済みスロットの編集に対応していません。"; return; }
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        var signed = await workspace.ReadAsync(selected.SlotId, stop.Token);
        if (signed is null) throw new InvalidDataException("署名済みのスロットを確認できません。");
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            _editSlotId = signed.Policy.SlotId;
            _editWasActive = selected.ActiveVolumes != 0;
            _editGeneration = signed.Policy.Generation;
            _editDigest = V8SlotSignatures.GetPolicyDigest(signed.Policy);
            Owners.Clear();
            ClearOwnerQr();
            OwnerCard = OwnerAccount = OwnerFingerprint = "";
            SlotPassphrase = SlotConfirmation = CommunicationPassphrase = VaultPassphrase = "";
            MaxVolumes = signed.Policy.MaxVolumes.ToString(CultureInfo.InvariantCulture);
            EditSummary = $"スロット {_editSlotId:D} / 世代 {_editGeneration} / 現在の上限 {signed.Policy.MaxVolumes}\n"
                + string.Join("\n", signed.Policy.Owners.Select(o => $"{o.UserId} · {o.Fingerprint}"));
            IsEditingSlot = true;
            Status = "現在の署名済み設定を確認し、変更後の許可所有者を別経路で照合してください。既存の添付は解除されません。";
        });
    });

    [RelayCommand]
    private void CancelSlotEdit()
    {
        if (!IsBusy) ClearSlotEdit();
    }

    private void ClearSlotEdit()
    {
        _editSlotId = Guid.Empty;
        _editGeneration = 0;
        _editDigest = null;
        _editWasActive = false;
        IsEditingSlot = false;
        EditSummary = "";
        Owners.Clear();
        ClearOwnerQr();
        OwnerCard = OwnerAccount = OwnerFingerprint = "";
        SlotPassphrase = SlotConfirmation = CommunicationPassphrase = VaultPassphrase = "";
        MaxVolumes = "1";
    }

    [RelayCommand]
    private Task SubmitSlotEditAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (!IsEditingSlot || IsReadOnly || _editDigest is not { } digest
            || _scope is not { } scope || _workspace is not { } workspace || !workspace.CanEditUnusedSlots
            || (_editWasActive && !workspace.CanEditActiveSlots)) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        string phrase = CommunicationPassphrase;
        CommunicationPassphrase = SlotPassphrase = SlotConfirmation = VaultPassphrase = "";
        if (!int.TryParse(MaxVolumes, NumberStyles.None, CultureInfo.InvariantCulture, out int maximum)
            || maximum is < 1 or > 1024 || Owners.Count == 0 || string.IsNullOrWhiteSpace(phrase))
            throw new ArgumentException("変更後の所有者・最大数・通信用パスワードを確認してください。");
        var owners = Owners.ToArray();
        byte[] bytes = StrictUtf8.GetBytes(phrase);
        V8PreparedReceiverSlotUpdate? prepared = null;
        bool accepted = false, exact = false;
        try
        {
            prepared = await workspace.PrepareReviewedUnusedUpdateAsync(_editSlotId, _editGeneration, digest,
                owners, maximum, bytes, stop.Token);
            accepted = await workspace.SubmitUpdateAsync(prepared, stop.Token);
            if (accepted)
                exact = prepared.Matches(await workspace.ReadAsync(prepared.SlotId, stop.Token));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // A failed/ambiguous result must be re-read and consciously prepared
            // again, never an automatic retry or a fresh-generation rebase.
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            ClearSlotEdit();
            Status = exact ? $"受け取りスロットの世代 {prepared!.Generation} を更新し、署名済み内容を照合しました。"
                : accepted ? "更新後の署名を確認できません。一覧と現在の設定を確認してください。"
                : "更新できませんでした。利用中または設定が変更された可能性があります。一覧を確認してください。";
        });
        await LoadPageAsync(0, ct);
    });

    [RelayCommand]
    private Task RefreshAsync(CancellationToken ct) => RunSessionBusyAsync(() => LoadPageAsync(0, ct));

    [RelayCommand]
    private Task NextPageAsync(CancellationToken ct) => RunSessionBusyAsync(() =>
        _nextOffset is int next && next > _offset ? LoadPageAsync(next, ct) : Task.CompletedTask);

    private async Task LoadPageAsync(int offset, CancellationToken ct)
    {
        if (_scope is not { } scope || _workspace is not { } workspace) return;
        using var operation = BeginOperation(app, ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(operation.Cancellation, scope.Cancellation);
        var page = await workspace.ListAsync(offset, stop.Token);
        operation.Commit(() =>
        {
            scope.EnsureCurrent();
            ClearReceivedPage();
            Slots.Clear();
            if (page is null)
            {
                ClearInputs();
                Status = "この接続先では受け取りスロットを管理できません。";
                return;
            }
            CanEditUnusedSlots = workspace.CanEditUnusedSlots;
            foreach (var item in page.Slots) Slots.Add(item);
            SlotListReady = true;
            _offset = offset;
            _nextOffset = page.NextOffset;
            HasNextPage = _nextOffset is not null;
        });
    }

    private void ClearInputs()
    {
        _discovery?.Dispose();
        _discovery = null;
        ClearReceivedPage();
        _workspace?.Dispose();
        _workspace = null;
        _identity = null;
        _draft = null;
        ClearSlotEdit();
        CanEditUnusedSlots = false;
        _offset = 0;
        _nextOffset = null;
        Available = IsBound = SlotListReady = HasDraft = HasNextPage = IsReadOnly = CanUseVault = false;
        ClearOwnerQr();
        SelfDeployment = SelfAccount = SelfFingerprint = ServerAddress = Status = "";
        OwnerCard = OwnerAccount = OwnerFingerprint = "";
        SlotPassphrase = SlotConfirmation = CommunicationPassphrase = VaultPassphrase = "";
        Owners.Clear();
        Slots.Clear();
    }

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        _scopeEnded.Dispose();
        _scope?.Dispose();
        _scope = null;
        ClearInputs();
    }
}
