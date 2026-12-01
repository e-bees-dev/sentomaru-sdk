using Microsoft.Maui.Hosting;

namespace Sentomaru.Hybrid.Maui.Lab;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp() => MauiApp.CreateBuilder().UseMauiApp<App>().Build();
}
