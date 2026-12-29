using System.Net;

namespace CistaNAS.Shared;

/// <summary>Authentication is rate-limited. Never automatically resend credentials.</summary>
public sealed class LoginRateLimitException : HttpRequestException
{
    public int? RetryAfterSeconds { get; }

    private LoginRateLimitException(int? seconds)
        : base(seconds is int wait
            ? $"ログイン試行が多すぎます。{wait} 秒待ってから再試行してください。"
            : "ログイン試行が多すぎます。しばらく待ってから再試行してください。",
            null, HttpStatusCode.TooManyRequests)
    {
        RetryAfterSeconds = seconds;
    }

    public static void ThrowIfRateLimited(HttpResponseMessage response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.StatusCode != HttpStatusCode.TooManyRequests) return;

        // Only display a positive, bounded server-provided delay. Missing,
        // malformed, expired or unreasonable metadata never implies success.
        var retry = response.Headers.RetryAfter;
        TimeSpan? delay = retry?.Delta;
        if (delay is null && retry?.Date is DateTimeOffset date)
            delay = date - DateTimeOffset.UtcNow;
        int? seconds = delay is { } value && value > TimeSpan.Zero && value <= TimeSpan.FromDays(1)
            ? (int)Math.Ceiling(value.TotalSeconds) : null;
        throw new LoginRateLimitException(seconds);
    }
}
