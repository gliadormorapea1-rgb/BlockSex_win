using Hisn.Engine;
using System.Security.Principal;

// The engine modifies machine-wide Windows resources (hosts, HKLM policies,
// firewall and DNS). It must only run elevated or as the installed service
// (LocalSystem). Fail before constructing workers so startup never produces a
// misleading "started" message followed by repeated access-denied failures.
if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("Hisn Windows Engine can only run on Windows.");
    Environment.ExitCode = 2;
    return;
}

using (var identity = WindowsIdentity.GetCurrent())
{
    var principal = new WindowsPrincipal(identity);
    if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
    {
        Console.Error.WriteLine(
            "Hisn Windows Engine requires an elevated Administrator token. " +
            "Install and start the HisnWindowsEngine Windows service, or run the engine as Administrator. " +
            "Do not launch the extracted executable as a standard user.");
        Environment.ExitCode = 5;
        return;
    }
}

Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "HisnWindowsEngine")
    .ConfigureServices(services => services.AddHostedService<EngineWorker>())
    .Build()
    .Run();
