using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CistaNAS.Client.Api;
using CistaNAS.Mobile.Core.Services;

namespace CistaNAS.Mobile.Core.ViewModels;

/// <summary>初回オンボーディング: 管理者ユーザーを作成し、認証情報を再入力するログイン画面へ。</summary>
public sealed partial class SetupViewModel(AppServices app) : SessionViewModelBase
{
    [ObservableProperty]
    private string _username = "";

    [ObservableProperty]
    private string _password = "";

    [ObservableProperty]
    private string _passwordConfirm = "";

    public string ServerAddress => app.Session.BaseAddress?.GetLeftPart(UriPartial.Authority) ?? "";

    public override string Title => "初期セットアップ";

    [RelayCommand]
    private Task SetupAsync(CancellationToken ct) => RunSessionBusyAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(Username)) throw new InvalidOperationException("ユーザー名を入力してください。");
        if (Password.Length < 8) throw new InvalidOperationException("パスワードは 8 文字以上にしてください。");
        if (Password != PasswordConfirm) throw new InvalidOperationException("パスワードが一致しません。");

        string username = Username, password = Password;
        using var operation = BeginOperation(app, ct);
        await app.Session.Api.RunInitialSetupAsync(username, password, operation.Cancellation);
        operation.Commit(() => app.Navigation.NavigateToRoot(new LoginViewModel(app)));
    });

    [RelayCommand]
    private void ChooseServer() => app.Navigation.NavigateToRoot(new ConnectViewModel(app));

    public override void OnNavigatedFrom()
    {
        base.OnNavigatedFrom();
        Password = PasswordConfirm = "";
    }
}
