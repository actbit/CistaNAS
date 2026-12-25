using CistaNAS.Shared;

namespace CistaNAS.Web.Services;

internal sealed class PasswordRotationBlockedException(string code)
    : InvalidOperationException(PasswordRotationErrors.MessageFor(code) ?? "パスワード変更を安全に実行できません。")
{
    internal string Code { get; } = code;
}
