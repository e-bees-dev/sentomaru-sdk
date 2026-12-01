#nullable enable
using System;
using System.Threading.Tasks;
using Sentomaru.Unity;
using UnityEngine;

// Smoke of the device roteiro: logs only method names and outcomes, never a signal value,
// session id or key. Put it on a GameObject of an empty scene. Fill the three fields for your HML app.
public class SentomaruSmoke : MonoBehaviour
{
    public string organization = "ebees";
    public string app = "demo";
    public string environment = "hml";
    public string enrollmentUrl = "https://api.hml.example/v1/ebees/demo/hml/installations";
    public string allowedHost = "api.hml.example";

    private async void Start()
    {
        try
        {
            var sdk = SentomaruUnity.Create();
            await sdk.InitializeAsync(organization, app, environment, enrollmentUrl, new[] { allowedHost });
            Debug.Log("SentomaruSmoke initialize OK");
            await sdk.StateAsync();
            Debug.Log("SentomaruSmoke state OK");
            await sdk.CollectSignalsAsync();
            Debug.Log("SentomaruSmoke collectSignals OK");
            await sdk.CollectSignalsSnapshotAsync();
            Debug.Log("SentomaruSmoke collectSignalsSnapshot OK");
            var session = await sdk.SessionIdAsync();
            Debug.Log("SentomaruSmoke sessionId " + (session != null ? "OK" : "null"));
            Debug.Log("SentomaruSmoke DONE");
        }
        catch (Sentomaru.Hybrid.SentomaruException e)
        {
            Debug.Log("SentomaruSmoke FAIL " + e.Code);
        }
    }
}
