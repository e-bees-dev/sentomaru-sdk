using UIKit;
using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab;

public class Program
{
    // Argumentos de lancamento -labauto | -labpolicy (disparo sem toque).
    static void Main(string[] args)
    {
        LabLaunch.Request(LabTriggerParser.FromArguments(args));
        UIApplication.Main(args, null, typeof(AppDelegate));
    }
}
