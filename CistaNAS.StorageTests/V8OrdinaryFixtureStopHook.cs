using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// Only the test runner explicitly loads this helper into its own isolated
// ordinary Program child on Windows. No product source references this type.
// The one action is graceful host shutdown after a private stdin command.
public static class StartupHook
{
    private static IDisposable? allListeners;
    private static IDisposable? hostingEvents;
    private static int armed;

    public static void Initialize()
    {
        allListeners = DiagnosticListener.AllListeners.Subscribe(new Observer<DiagnosticListener>(listener =>
        {
            if (listener.Name != "Microsoft.Extensions.Hosting") return;
            hostingEvents = listener.Subscribe(new Observer<KeyValuePair<string, object?>>(entry =>
            {
                if (entry.Key != "HostBuilt" || entry.Value is not IHost host
                    || Interlocked.Exchange(ref armed, 1) != 0) return;
                var lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
                _ = Task.Run(async () =>
                {
                    if (await Console.In.ReadLineAsync() != "CISTANAS_FIXTURE_STOP") return;
                    Console.WriteLine("V8_STANDARD_WINDOWS_FIXTURE_GRACEFUL_STOP_REQUESTED");
                    lifetime.StopApplication();
                });
            }));
        }));
    }

    private sealed class Observer<T>(Action<T> next) : IObserver<T>
    {
        public void OnNext(T value) => next(value);
        public void OnError(Exception error) { }
        public void OnCompleted() { }
    }
}
