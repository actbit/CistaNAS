using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using CistaNAS.Client.Api;
using CistaNAS.Client.Services;
using CistaNAS.Client.ViewModels;
using CistaNAS.Shared.Crypto.V8;

namespace CistaNAS.Client.Views;

public partial class V8ReceiverSlotsWindow : Window
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonSerializerOptions CardJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 4,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private readonly DesktopV8ReceiverSession? _session;
    private readonly List<V8VerifiedSlotOwner> _owners = [];
    private readonly CancellationTokenSource _dismissed = new();
    private readonly CancellationToken _cancel;
    private readonly CancellationTokenRegistration _logout;
    private V8ReceiverSlotWorkspace? _workspace;
    private V8PreparedReceiverSlot? _pending;
    private V8ReceiverSlotRegistration? _edit;
    private bool _editWasActive;
    private IReadOnlyList<V8ReceiverSlotSummary> _listed = [];
    private Guid _deployment;
    private int? _nextOffset;
    private bool _busy;
    private V8ContactQr.Candidate? _ownerQr;

    public V8ReceiverSlotsWindow()
    {
        InitializeComponent();
        _cancel = _dismissed.Token;
    }

    internal V8ReceiverSlotsWindow(DesktopV8ReceiverSession session) : this()
    {
        _session = session;
        VaultCreateActions.IsVisible = session.Client.CanUsePasswordVault;
        _logout = session.Lifetime.Register(() => Dispatcher.UIThread.Post(() =>
        {
            if (!_cancel.IsCancellationRequested) Close();
        }));
    }

    private bool IsCurrent => !_cancel.IsCancellationRequested && _session is { Lifetime.IsCancellationRequested: false };

    protected override void OnClosed(EventArgs e)
    {
        _dismissed.Cancel();
        ClearPasswords();
        _pending = null;
        _edit = null;
        _listed = [];
        _owners.Clear();
        _workspace?.Dispose();
        _logout.Dispose();
        _dismissed.Dispose();
        base.OnClosed(e);
    }

    private async void ConnectClick(object? sender, RoutedEventArgs args)
    {
        await RunAsync(async () =>
        {
            if (_session is not { } session || !Guid.TryParseExact(Deployment.Text, "D", out var deployment)
                || !V8ContactIdentity.TryConfirmPin(session.State.Enrollment?.Card, deployment,
                    SelfId.Text, SelfFingerprint.Text, out var pin))
            {
                Result.Text = "このログインの導入 ID・自分の ID・署名指紋を照合できませんでした。";
                return;
            }
            using var candidate = new V8ReceiverSlotWorkspace(session.Client, session.State, deployment, pin!, session.Lifetime);
            var page = await candidate.ListAsync(ct: _cancel);
            if (!IsCurrent) return;
            if (page is null)
            {
                Result.Text = "このサーバーでは受信スロットを利用できません。";
                return;
            }

            // A successful list proves the optional receiver endpoint exists. Keep only the
            // new workspace bound to this window/session, never server-derived trust inputs.
            _workspace = new(session.Client, session.State, deployment, pin!, session.Lifetime);
            _deployment = deployment;
            TrustPanel.IsVisible = false;
            ManagementPanel.IsVisible = true;
            ShowPage(page);
        });
    }

    private async void ExportQrClick(object? sender, RoutedEventArgs args) =>
        await UseOwnCardAsync((card, ct) => V8ContactQrFiles.ExportAsync(this, card, ct), "署名指紋 QR を保存しました。");

    private async void CopyQrCardClick(object? sender, RoutedEventArgs args) =>
        await UseOwnCardAsync((card, ct) => V8ContactQrFiles.CopyCardAsync(this, card, ct), "公開カードだけをコピーしました。");

    private Task UseOwnCardAsync(Func<V8ContactIdentityCard, CancellationToken, Task<bool>> action, string message) => RunAsync(async () =>
    {
        if (_workspace is null || _session is not { } session || session.State.Enrollment?.Card is not { } card) return;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_cancel, session.Lifetime);
        if (await action(card, stop.Token) && IsCurrent) Result.Text = message;
    });

    private async void ImportQrClick(object? sender, RoutedEventArgs args) => await RunAsync(async () =>
    {
        if (_workspace is null || _pending is not null || _session is not { } session) return;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_cancel, session.Lifetime);
        ClearQr();
        try
        {
            var qr = await V8ContactQrFiles.ImportAsync(this, stop.Token);
            if (!IsCurrent || qr is null) return;
            if (qr.DeploymentId != _deployment) throw new InvalidDataException();
            _ownerQr = qr;
            SetQrFieldsEnabled(false);
            QrSummary.Text = $"未照合の QR\n導入 ID: {qr.DeploymentId:D}\n所有者 ID: {qr.AccountId}\n署名指紋: {qr.Fingerprint}";
            Result.Text = "本人から直接受け取った QR であることを確認し、別に受け取った公開カードを貼り付けてください。";
        }
        catch (Exception e) when (e is IOException or InvalidDataException or InvalidOperationException)
        {
            if (IsCurrent) Result.Text = "この導入 ID の V8 署名指紋 QR が入った PNG/JPEG（4 MiB、長辺 2048 以下）を選んでください。";
        }
    });

    private void ClearQrClick(object? sender, RoutedEventArgs args)
    {
        if (IsCurrent && !_busy) ClearQr();
    }

    private void ClearQr()
    {
        _ownerQr = null;
        QrSummary.Text = "";
        SetQrFieldsEnabled(true);
    }

    private void SetQrFieldsEnabled(bool enabled) => OwnerId.IsEnabled = OwnerFingerprint.IsEnabled = enabled;

    private void AddOwnerClick(object? sender, RoutedEventArgs args)
    {
        if (!IsCurrent || _workspace is null || _busy || _pending is not null) return;
        try
        {
            if (OwnerCard.Text is not { Length: > 0 and <= 16_384 } json || _owners.Count >= 64)
                throw new ArgumentException();
            var card = JsonSerializer.Deserialize<V8ContactIdentityCard>(json, CardJson);
            var owner = _ownerQr is { } qr ? qr.ConfirmCard(card, _deployment)
                : V8VerifiedSlotOwner.Confirm(card, _deployment, OwnerId.Text ?? "", OwnerFingerprint.Text ?? "");
            if (_owners.Any(x => x.OwnerId == owner.OwnerId))
            {
                Result.Text = "この所有者は既に照合済みです。";
                return;
            }
            _owners.Add(owner);
            OwnerRows.ItemsSource = _owners.Select(x => $"{x.OwnerId} · {x.SigningFingerprint}").ToArray();
            OwnerCard.Text = OwnerId.Text = OwnerFingerprint.Text = "";
            ClearQr();
            Result.Text = "";
        }
        catch (Exception e) when (e is ArgumentException or System.IO.InvalidDataException or JsonException)
        {
            Result.Text = "公開カード、別経路の所有者 ID と指紋を確認してください（最大 64 人）。";
        }
    }

    private void ClearOwnersClick(object? sender, RoutedEventArgs args)
    {
        if (_busy || _pending is not null) return;
        _owners.Clear();
        OwnerRows.ItemsSource = null;
    }

    private async void RefreshClick(object? sender, RoutedEventArgs args) => await RunAsync(() => LoadPageAsync(0));
    private async void NextClick(object? sender, RoutedEventArgs args)
    {
        if (_nextOffset is { } next) await RunAsync(() => LoadPageAsync(next));
    }

    private async Task LoadPageAsync(int offset)
    {
        if (_workspace is not { } workspace) return;
        var page = await workspace.ListAsync(offset, _cancel);
        if (!IsCurrent) return;
        if (page is null)
        {
            Result.Text = "このサーバーでは受信スロットを利用できません。";
            return;
        }
        ShowPage(page);
    }

    private void ShowPage(V8ReceiverSlotPage page)
    {
        _listed = page.Slots.ToArray();
        SlotRows.ItemsSource = _listed.Select(x => $"{x.SlotId:D} · {x.ActiveVolumes}/{x.MaxVolumes}").ToArray();
        SlotRows.SelectedIndex = -1;
        BeginSlotEdit.IsVisible = _workspace?.CanEditUnusedSlots == true && _edit is null;
        _nextOffset = page.NextOffset;
        NextPage.IsVisible = _nextOffset.HasValue;
    }

    private async void BeginEditClick(object? sender, RoutedEventArgs args) => await RunAsync(async () =>
    {
        if (_workspace is not { } workspace || !workspace.CanEditUnusedSlots || _pending is not null || _edit is not null
            || SlotRows.SelectedIndex < 0 || SlotRows.SelectedIndex >= _listed.Count) return;
        var selection = _listed[SlotRows.SelectedIndex];
        if (!workspace.CanEditSlot(selection)) { Result.Text = "このサーバーは利用中のスロットの編集に対応していません。"; return; }
        var proof = await workspace.ReadAsync(selection.SlotId, _cancel);
        if (!IsCurrent || proof is null) return;
        ClearEdit();
        _edit = proof;
        _editWasActive = selection.ActiveVolumes != 0;
        MaxVolumes.Text = proof.Policy.MaxVolumes.ToString(CultureInfo.InvariantCulture);
        ReviewedPolicy.Text = $"スロット {proof.Policy.SlotId:D} / 世代 {proof.Policy.Generation} / 現在の上限 {proof.Policy.MaxVolumes}\n"
            + string.Join("\n", proof.Policy.Owners.Select(o => $"{o.UserId} · {o.Fingerprint}"));
        EditPanel.IsVisible = SubmitSlotEdit.IsVisible = true;
        CreateTitle.IsVisible = SlotPassword.IsVisible = CreateSlotButton.IsVisible = VaultCreateActions.IsVisible = BeginSlotEdit.IsVisible = false;
        Result.Text = "署名済みの現在設定を照合しました。変更は今後の添付に適用され、既存の添付は解除されません。";
    });

    private void CancelEditClick(object? sender, RoutedEventArgs args)
    {
        if (!_busy && IsCurrent) ClearEdit();
    }

    private void ClearEdit()
    {
        _edit = null; _editWasActive = false; ReviewedPolicy.Text = "";
        _owners.Clear(); OwnerRows.ItemsSource = null; ClearQr();
        OwnerCard.Text = OwnerId.Text = OwnerFingerprint.Text = ""; MaxVolumes.Text = "1";
        ClearPasswords();
        EditPanel.IsVisible = SubmitSlotEdit.IsVisible = false;
        CreateTitle.IsVisible = SlotPassword.IsVisible = CreateSlotButton.IsVisible = true;
        VaultCreateActions.IsVisible = _session?.Client.CanUsePasswordVault == true;
        BeginSlotEdit.IsVisible = _workspace?.CanEditUnusedSlots == true;
    }

    private async void SubmitEditClick(object? sender, RoutedEventArgs args) => await RunAsync(async () =>
    {
        if (_workspace is not { } workspace || _edit is not { } proof || !workspace.CanEditUnusedSlots || (_editWasActive && !workspace.CanEditActiveSlots)) return;
        byte[] phrase = [];
        bool exact = false, accepted = false;
        try
        {
            if (!int.TryParse(MaxVolumes.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int max)
                || max is < 1 or > 1024 || _owners.Count == 0) throw new ArgumentException();
            phrase = ReadPassword(CommunicationPassword);
            ClearPasswords();
            var draft = await workspace.PrepareReviewedUnusedUpdateAsync(proof.Policy.SlotId, proof.Policy.Generation,
                V8SlotSignatures.GetPolicyDigest(proof.Policy), _owners.ToArray(), max, phrase, _cancel);
            accepted = await workspace.SubmitUpdateAsync(draft, _cancel);
            if (accepted) exact = draft.Matches(await workspace.ReadAsync(draft.SlotId, _cancel));
        }
        catch (Exception) { /* Explicitly reload/review; never auto retry an ambiguous update. */ }
        finally
        {
            CryptographicOperations.ZeroMemory(phrase);
            if (IsCurrent)
            {
                ClearEdit();
                Result.Text = exact ? "受信スロットを更新し、署名済み内容を照合しました。"
                    : accepted ? "更新後の署名を確認できません。現在の設定を確認してください。"
                    : "更新できませんでした。利用中または設定が変更された可能性があります。";
            }
        }
        if (IsCurrent) await LoadPageAsync(0);
    });

    private async void CreateClick(object? sender, RoutedEventArgs args) => await CreateAsync(false);
    private async void CreateWithVaultClick(object? sender, RoutedEventArgs args) => await CreateAsync(true);

    private Task CreateAsync(bool useVault) => RunAsync(async () =>
        {
            if (_workspace is not { } workspace || _pending is not null || _edit is not null || _session is not { } session
                || !session.Client.CanWriteExistingVolumeControlPlane || useVault && !session.Client.CanUsePasswordVault) return;
            byte[] a = [], b = [];
            try
            {
                if (!int.TryParse(MaxVolumes.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var max)
                    || max is < 1 or > 1024 || _owners.Count == 0)
                    throw new ArgumentException();
                a = ReadPassword(SlotPassword);
                b = ReadPassword(useVault ? VaultPassphrase : CommunicationPassword);
                ClearPasswords();
                var owners = _owners.ToArray();
                // Do not block the Avalonia thread on the two local KDFs.
                var prepared = useVault
                    ? await workspace.PrepareCreateWithVaultAsync(owners, max, a, b, _cancel)
                    : await Task.Run(() => workspace.PrepareCreate(owners, max, a, b, _cancel), _cancel);
                if (!IsCurrent) return;
                _pending = prepared;
                RetryCreate.IsVisible = true;
            }
            catch (Exception e) when (e is ArgumentException or CryptographicException)
            {
                if (IsCurrent)
                    Result.Text = useVault
                        ? "保管庫のパスフレーズ、登録済みの通信用項目とスロットの入力を確認してください。"
                        : "所有者、最大数、2 つの異なるパスワードと通信パスワードの登録を確認してください。";
                return;
            }
            finally
            {
                ClearPasswords();
                CryptographicOperations.ZeroMemory(a);
                CryptographicOperations.ZeroMemory(b);
            }
            await SubmitPendingAsync();
        });

    private async void RetryClick(object? sender, RoutedEventArgs args)
    {
        ClearPasswords();
        await RunAsync(SubmitPendingAsync);
    }

    private async Task SubmitPendingAsync()
    {
        if (_workspace is not { } workspace || _pending is not { } draft) return;
        var status = await workspace.SubmitAsync(draft, _cancel);
        if (!IsCurrent) return;
        if (status == V8ReceiverSlotCreation.Created)
        {
            _pending = null;
            RetryCreate.IsVisible = false;
            Result.Text = $"受信スロット {draft.SlotId:D} を作成しました。";
            await LoadPageAsync(0);
        }
        else if (status == V8ReceiverSlotCreation.AlreadyRegistered)
        {
            // Registration conflicts are not silently treated as success; inspect verified
            // readback rather than creating a second slot with fresh keys.
            var detail = await workspace.ReadAsync(draft.SlotId, _cancel);
            if (IsCurrent)
                Result.Text = detail is null ? "同じスロット ID の登録状態を確認できませんでした。"
                    : $"スロット {draft.SlotId:D} は既に登録されています。一覧を更新して確認してください。";
            if (IsCurrent && detail is not null) { _pending = null; RetryCreate.IsVisible = false; }
        }
        else
            Result.Text = "サーバーで登録済み署名 ID を確認できませんでした。";
    }

    private static byte[] ReadPassword(TextBox source)
    {
        if (source.Text is not { Length: >= 1 and <= 1024 } value
            || StrictUtf8.GetByteCount(value) > 1024)
            throw new ArgumentException();
        return StrictUtf8.GetBytes(value);
    }

    private void ClearPasswords() => SlotPassword.Text = CommunicationPassword.Text = VaultPassphrase.Text = "";

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy || !IsCurrent) return;
        _busy = true;
        TrustPanel.IsEnabled = ManagementPanel.IsEnabled = false;
        try { await action(); }
        catch (V8SlotVaultUnavailableException)
        {
            _pending = null;
            RetryCreate.IsVisible = false;
            if (IsCurrent)
                Result.Text = "保管庫の通信用項目を利用できません。保管庫の設定とスロット一覧を確認してください。";
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or OperationCanceledException
            or System.Net.Http.HttpRequestException or System.IO.IOException or System.IO.InvalidDataException
            or JsonException or CryptographicException or UnauthorizedAccessException
            or NotSupportedException or System.Runtime.InteropServices.ExternalException)
        {
            if (IsCurrent)
                Result.Text = _pending is null ? "処理を完了できませんでした。接続と登録状態を確認してください。"
                    : $"スロット {_pending.SlotId:D} の登録結果を確認できません。同じスロットの登録確認・再試行を選んでください。";
        }
        finally
        {
            _busy = false;
            if (IsCurrent) TrustPanel.IsEnabled = ManagementPanel.IsEnabled = true;
        }
    }
}
