using CistaNAS.Fuse;

namespace CistaNAS.Fuse.Tests;

public sealed class FuseRequestTimeoutTests
{
    [Theory]
    [InlineData(false, null, 15)]
    [InlineData(false, "bad-writable-value", 15)]
    [InlineData(true, null, 60)]
    [InlineData(true, "", 60)]
    [InlineData(true, "15", 15)]
    [InlineData(true, "120", 120)]
    public void ReadOnlyIsUnchangedAndWritableTimeoutIsBounded(bool writable, string? value, int seconds)
        => Assert.Equal(TimeSpan.FromSeconds(seconds), FuseRequestTimeout.ForMount(writable, value));

    [Theory]
    [InlineData("14")]
    [InlineData("121")]
    [InlineData("-60")]
    [InlineData("1e2")]
    [InlineData("999999999999999999")]
    public void InvalidWritableOverrideIsRejected(string value)
        => Assert.Throws<ArgumentException>(() => FuseRequestTimeout.ForMount(writable: true, writableOverride: value));
}
