#nullable enable
using System;
using Sentomaru.Unity;
using UnityEngine;

// iOS simulator probe (lab only). Logs `initialize` and `state` outcomes and nothing else: no signal value, no key, no session id.
// The app has no network call: the enrollment URL is a reserved `.invalid` host and `enroll` is never called. On a simulator build
// without a provisioning profile the expected line is `SentomaruIosProbe state=NotEnrolled`.
public sealed class SentomaruIosProbe : MonoBehaviour
{
    private async void Start()
    {
        try
        {
            var sdk = SentomaruUnity.Create();
            await sdk.InitializeAsync("ios", "probe", "lab", "https://ios-probe.invalid/integrity/v1/ios/probe/lab/installations", new[] { "ios-probe.invalid" });
            Debug.Log("SentomaruIosProbe initialize=OK");
            Debug.Log("SentomaruIosProbe state=" + await sdk.StateAsync());
        }
        catch (Sentomaru.Hybrid.SentomaruException e) { Debug.Log("SentomaruIosProbe error=" + e.Code); }
        catch (Exception e) { Debug.Log("SentomaruIosProbe failed=" + e.GetType().Name); }
    }
}
