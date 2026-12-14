using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Mobile.Core.ViewModels;

/// <summary>一覧表示用のアイテム (server / e2ee 共通)。</summary>
public sealed class FileItem
{
    public required string Name { get; init; }
    public string? DirectoryId { get; init; }
    public required string FullPath { get; init; }
    public required bool IsFolder { get; init; }
    public string Icon { get; init; } = FileCategoryService.FolderIcon;
    public string SizeText { get; init; } = "";
    public FileCategory Category { get; init; } = FileCategory.Other;
    public FileMetadata? ServerMeta { get; init; }
    public E2eeFileEntry? E2eeEntry { get; init; }
}

/// <summary>
/// ファイルブラウザ。
/// server モード: 全ファイル一覧から FileTreeBuilder でフォルダツリーを構築。
/// e2ee モード: 親ディレクトリ ID に従って復号済みの名前を表示。
/// </summary>
public sealed partial class FileBrowserViewModel(AppServices app, VolumeListItem volume) : SessionViewModelBase
{
    private List<FileMetadata>? _serverFiles;
    private List<(string Name, E2eeDirectoryEntry Entry)> _directories = [];
    private readonly Stack<string> _directoryIds = new();
    private List<(string Name, E2eeFileEntry Entry)>? _e2eeFiles;

    public ObservableCollection<FileItem> Items { get; } = [];

    [ObservableProperty]
    private string _currentPath = "";

    [ObservableProperty]
    private bool _canGoUp;

    public string VolumeName => volume.Name;

    public bool IsE2ee => IsE2eeVolume(volume);

    public string ModeBadge => IsE2ee ? "E2EE" : "サーバー暗号化";

    public override string Title => volume.Name;

    public override async void OnNavigatedTo()
    {
        base.OnNavigatedTo();
        await RunSessionBusyAsync(() => LoadCoreAsync(CancellationToken.None));
    }

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        _serverFiles = null;
        _e2eeFiles?.Clear();
        _e2eeFiles = null;
        _directories.Clear();
        Items.Clear();
    }

    public sealed record UploadSource(string Name, long? Length, Func<Stream> OpenRead);

    public Task PickAndUploadAsync(Func<Task<UploadSource?>> pickFile, CancellationToken ct = default)
        => RunSessionBusyAsync(async () =>
        {
            using var operation = BeginOperation(app, ct);
            if (!IsE2ee)
                throw new InvalidOperationException("サーバー暗号化ボリュームでは上書きしないアップロードを利用できません。");

            _directoryIds.TryPeek(out string? parentDirectory);
            UploadSource? source = await pickFile();
            operation.EnsureCurrent();
            if (source is null) return;
            if (string.IsNullOrWhiteSpace(source.Name) || source.Name is "." or ".."
                || source.Name.Contains('/') || source.Name.Contains('\\') || source.Name.Any(char.IsControl))
                throw new InvalidDataException("アップロードできないファイル名です。");
            if (source.Length is not >= 0)
                throw new InvalidOperationException("ファイルサイズを取得できないため、アップロードできません。");

            await using (Stream input = source.OpenRead())
            {
                await app.Transfer.UploadAsync(volume.Name, source.Name, input, source.Length.Value,
                    ct: operation.Cancellation, requireUniqueName: true, parentDirectoryId: parentDirectory);
            }

            operation.EnsureCurrent();
            try { await LoadCoreAsync(operation.Cancellation); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw new IOException("アップロードは完了しましたが、一覧を更新できませんでした。", ex);
            }
        });

    [RelayCommand]
    private Task RefreshAsync(CancellationToken ct) => RunSessionBusyAsync(() => LoadCoreAsync(ct));

    private async Task LoadCoreAsync(CancellationToken ct)
    {
        using var operation = BeginOperation(app, ct);
        if (IsE2ee)
        {
            E2eeListEntriesResponse catalog;
            try { catalog = await app.Session.Api.ListEntriesAsync(volume.Name, operation.Cancellation); }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound
                && !volume.Name.StartsWith("group__", StringComparison.Ordinal))
            {
                catalog = new() { Files = await app.Session.Api.ListFilesAsync(volume.Name, operation.Cancellation) };
            }
            operation.Commit(() =>
            {
                _e2eeFiles = BuildE2eeFiles(catalog.Files);
                _directories = [];
                foreach (var dir in catalog.Directories)
                {
                    string? name = app.E2ee.HasKey(volume.Name)
                        ? E2eeFileTransferService.TryDecryptName(dir.EncryptedName, app.E2ee.GetMasterKey(volume.Name))
                        : null;
                    if (name is null && app.E2ee.TryGetV2State(volume.Name, out var keys))
                        name = TryDecryptNameV2(keys!, dir.EncryptedName, 0);
                    if (!string.IsNullOrEmpty(name) && name is not "." and not ".." && !name.Contains('/'))
                        _directories.Add((name, dir));
                }
                RefreshChildren();
            });
        }
        else
        {
            // インスタンス側 ListFilesAsync (E2EE 用) と同名のため拡張メソッドを明示呼び出し
            var files = await CistaNasApiClientFiles.ListFilesAsync(app.Session.Api, volume.Name, operation.Cancellation);
            operation.Commit(() => { _serverFiles = files; RefreshChildren(); });
        }
    }

    /// <summary>E2EE: 一覧を取得して名前を復号する。復号できないエントリは (他ユーザーの鍵のため) スキップ表示。</summary>
    private List<(string Name, E2eeFileEntry Entry)> BuildE2eeFiles(List<E2eeFileEntry> entries)
    {
        List<(string Name, E2eeFileEntry Entry)> files = [];
        bool hasV2 = app.E2ee.TryGetV2State(volume.Name, out E2eeV2VolumeState? v2);
        byte[]? masterKey = app.E2ee.HasKey(volume.Name) ? app.E2ee.GetMasterKey(volume.Name) : null;

        foreach (E2eeFileEntry e in entries)
        {
            string? name;
            if (e.KeyEpoch >= 1 && hasV2)
            {
                name = TryDecryptNameV2(v2!, e.EncryptedName, e.KeyEpoch);
            }
            else if (masterKey is not null)
            {
                name = E2eeFileTransferService.TryDecryptName(e.EncryptedName, masterKey);
            }
            else
            {
                // v1 ファイルを masterKey なし (v2 メンバー) では読めない
                name = null;
            }
            if (name is null) continue;
            files.Add((name, e));
        }
        files.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return files;
    }

    /// <summary>
    /// v2 のファイル名復号。名前はアップロード時点の epoch の GroupKey で暗号化され、
    /// rotation + rewrap でも再暗号化されないため、entry.KeyEpoch を優先して保持する全 epoch を試す。
    /// </summary>
    private static string? TryDecryptNameV2(E2eeV2VolumeState v2, string encryptedName, int keyEpoch)
    {
        if (v2.HasEpoch(keyEpoch))
        {
            string? name = E2eeFileTransferService.TryDecryptName(encryptedName, v2.GetGroupKey(keyEpoch));
            if (name is not null) return name;
        }
        for (int epoch = v2.CurrentEpoch; epoch >= 1; epoch--)
        {
            if (epoch == keyEpoch || !v2.HasEpoch(epoch)) continue;
            string? name = E2eeFileTransferService.TryDecryptName(encryptedName, v2.GetGroupKey(epoch));
            if (name is not null) return name;
        }
        return null;
    }

    private void RefreshChildren()
    {
        Items.Clear();
        if (IsE2ee)
        {
            string? parent = _directoryIds.TryPeek(out var id) ? id : null;
            string prefix = CurrentPath.Length == 0 ? "" : CurrentPath + "/";
            foreach (var (name, directory) in _directories.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                if (directory.ParentDirectoryId != parent || _directoryIds.Contains(directory.DirectoryId)) continue;
                Items.Add(new FileItem
                {
                    Name = name, FullPath = prefix + name, IsFolder = true, DirectoryId = directory.DirectoryId
                });
            }
            foreach (var (name, entry) in _e2eeFiles ?? [])
            {
                if (entry.ParentDirectoryId != parent) continue;
                var category = FileCategoryService.Categorize(name);
                Items.Add(new FileItem
                {
                    Name = name,
                    FullPath = prefix + name,
                    IsFolder = false,
                    Icon = FileCategoryService.GetIcon(category),
                    Category = category,
                    SizeText = FileCategoryService.FormatSize(E2eeFileTransferService.ComputePlainLength(entry)),
                    E2eeEntry = entry,
                });
            }
        }
        else
        {
            foreach (FileNode node in FileTreeBuilder.GetChildren(_serverFiles ?? [], CurrentPath))
            {
                Items.Add(new FileItem
                {
                    Name = node.Name,
                    FullPath = node.FullPath,
                    IsFolder = node.IsFolder,
                    Icon = node.IsFolder ? FileCategoryService.FolderIcon : FileCategoryService.GetIcon(node.Category),
                    Category = node.Category,
                    SizeText = node.IsFolder ? "" : FileCategoryService.FormatSize(node.Length),
                    ServerMeta = node.IsFolder ? null : new FileMetadata
                    {
                        Name = node.FullPath,
                        Length = node.Length,
                        ModifiedAt = node.ModifiedAt,
                    },
                });
            }
        }
        CanGoUp = FileTreeBuilder.GetParentPath(CurrentPath) is not null;
    }

    [RelayCommand]
    private void OpenItem(FileItem item)
    {
        if (IsBusy) return;
        if (item.IsFolder)
        {
            if (item.DirectoryId is not null) _directoryIds.Push(item.DirectoryId);
            CurrentPath = item.FullPath;
            RefreshChildren();
            return;
        }

        switch (item.Category)
        {
            case FileCategory.Image:
                app.Navigation.NavigateTo(new ImageViewerViewModel(app, this, item));
                break;
            case FileCategory.Text:
                app.Navigation.NavigateTo(new TextViewerViewModel(app, this, item));
                break;
            default:
                app.Navigation.NavigateTo(new StreamingViewerViewModel(app, this, item));
                break;
        }
    }

    [RelayCommand]
    private void GoUp()
    {
        if (IsBusy) return;
        if (FileTreeBuilder.GetParentPath(CurrentPath) is not { } parent) return;
        if (IsE2ee) _directoryIds.TryPop(out _);
        CurrentPath = parent;
        RefreshChildren();
    }

    /// <summary>E2EE モードのボリュームからこの画面が出たとき、鍵をロックする。</summary>
    [RelayCommand]
    private void LockVolume()
    {
        app.E2ee.RemoveKey(volume.Name);
        if (app.Navigation.GoBack()) return;
        app.Navigation.NavigateToRoot(new VolumesViewModel(app));
    }

    private static bool IsE2eeVolume(VolumeListItem v) =>
        string.Equals(v.EncryptionMode, "e2ee", StringComparison.OrdinalIgnoreCase)
        || string.Equals(v.EncryptionMode, "group-e2ee", StringComparison.OrdinalIgnoreCase);
}
