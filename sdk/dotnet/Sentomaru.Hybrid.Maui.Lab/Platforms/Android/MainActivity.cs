using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Sentomaru.Hybrid.Maui.Lab.Core;

namespace Sentomaru.Hybrid.Maui.Lab;

// Name fixo: o componente fica previsivel para o `adb shell am start` do disparo sem toque.
[Activity(Name = "br.com.ebees.sentomaru.lab.MainActivity", Theme = "@style/Maui.SplashTheme", MainLauncher = true, Exported = true,
    LaunchMode = LaunchMode.SingleTop, ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public class MainActivity : MauiAppCompatActivity
{
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        Read(Intent);
        // D-05d-6 (so laboratorio, so emulador): `--ez d05dwait true` faz uma thread esperar um depurador (`jdwp_waiting`);
        // `--ez raspprobe true` roda a sonda do RASP (Platforms/Android/RaspProbe.cs).
        if (Intent?.GetBooleanExtra("d05dwait", false) == true)
            new Thread(Debug.WaitForDebugger) { IsBackground = true, Name = "d05d-wait" }.Start();
        if (Intent?.GetBooleanExtra("raspprobe", false) == true) Platforms.Android.RaspProbe.Start();
    }

    protected override void OnNewIntent(Intent? intent)
    {
        base.OnNewIntent(intent);
        Read(intent);
    }

    // adb shell am start -n br.com.ebees.sentomaru.lab/br.com.ebees.sentomaru.lab.MainActivity --es labmode auto|policy
    private static void Read(Intent? intent) => LabLaunch.Request(LabTriggerParser.FromIntentExtra(intent?.GetStringExtra(LabTriggerParser.IntentExtra)));
}
