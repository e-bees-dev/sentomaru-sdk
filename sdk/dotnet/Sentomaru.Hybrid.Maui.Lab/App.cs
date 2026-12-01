namespace Sentomaru.Hybrid.Maui.Lab;

public sealed class App : Application
{
    protected override Window CreateWindow(IActivationState? activationState) => new(new SplashPage());
}
