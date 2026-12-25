namespace CistaNAS.Mobile.Core.Abstractions;

/// <summary>
/// 接続先設定と実行中のログイン名。JWT やパスワードはここに置かない。
/// </summary>
public interface IAppSettings
{
    /// <summary>旧版の単一接続先。移行のための読み取り専用値。</summary>
    string? ServerUrl { get; }
    string? ServerProfilesJson { get; set; }
    string? PreviewLimitsJson { get => null; set { } }
    /// <summary>現在のログイン名。Android では永続化しない。</summary>
    string? Username { get; set; }

    /// <summary>設定を永続化する。</summary>
    void Save();
}
