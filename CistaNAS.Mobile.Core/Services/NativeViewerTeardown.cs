namespace CistaNAS.Mobile.Core.Services;

/// <summary>Attempt every release before handing control back to the platform.</summary>
public static class NativeViewerTeardown
{
    public static int Complete(Action completePlatformTeardown, params Action[] releaseSteps)
    {
        int failures = 0;
        try
        {
            foreach (Action release in releaseSteps)
            {
                // A native/player exception must not strand independent resources.
                try { release(); }
                catch (Exception) { failures++; }
            }
        }
        finally
        {
            completePlatformTeardown();
        }
        return failures;
    }
}
