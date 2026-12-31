using Hisn.Engine;

Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "HisnWindowsEngine")
    .ConfigureServices(services => services.AddHostedService<EngineWorker>())
    .Build()
    .Run();
