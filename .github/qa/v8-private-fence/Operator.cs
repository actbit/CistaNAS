using CistaNAS.Web.Configuration;
try
{
    using var fence = V8PrivateLocalFence.Acquire(args[0]);
    Console.WriteLine("MAINTENANCE_HELD_SAME_LOCAL_FENCE");
    await Task.Delay(TimeSpan.FromSeconds(60));
}
catch (InvalidOperationException e) { Console.Error.WriteLine(e.Message); Environment.ExitCode = 42; }
