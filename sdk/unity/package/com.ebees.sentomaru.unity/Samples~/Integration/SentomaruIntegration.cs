#nullable enable
using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using Sentomaru.Unity.Samples.Integration;
using UnityEngine;
using UnityEngine.Networking;

// Integration sample: initialize, state, enroll when needed, then one signed request. Put it on a GameObject of an empty scene and fill
// the fields for YOUR backend. It logs step names and outcomes only, never a signal value, session id, key or token.
// "evaluate" and "bind session" are endpoints of the Sentomaru API that your backend calls with the signed headers this request carries;
// they are not methods of the bridge.
public class SentomaruIntegration : MonoBehaviour
{
    public string organization = "your-org";
    public string app = "your-app";
    public string environment = "hml";
    public string enrollmentUrl = "https://api.example.invalid/v1/your-org/your-app/hml/installations";
    public string allowedHost = "api.example.invalid";
    [Tooltip("Your backend: issues {challengeId, challenge, attestationChallenge, expiresAt}.")]
    public string challengeUrl = "https://backend.example.invalid/integrity/challenges";
    [Tooltip("Your backend: the request to sign and send (it calls evaluate / bind session on the server).")]
    public string protectedUrl = "https://backend.example.invalid/play/start";
    public string operation = "play.start";

    [Serializable] private class ChallengeResponse { public string challengeId = ""; public string challenge = ""; public string attestationChallenge = ""; public string expiresAt = ""; }

    private async void Start()
    {
        var sdk = SentomaruUnity.Create();
        var config = new FlowConfig { Organization = organization, App = app, Environment = environment, EnrollmentUrl = enrollmentUrl, AllowedHost = allowedHost };
        var report = await SentomaruIntegrationFlow.PrepareAsync(sdk, Application.platform.ToString(), config, async ct => await FetchChallenge());
        foreach (var line in report.Log) Debug.Log("SentomaruIntegration " + line);
        if (report.NeedsAttention) { Debug.Log("SentomaruIntegration key invalidated: decide whether to reset and enroll again"); return; }
        if (!report.Ready) { Debug.Log("SentomaruIntegration not ready: " + report.Error + " " + report.ErrorCode); return; }

        try
        {
            using var request = new UnityWebRequest(protectedUrl, UnityWebRequest.kHttpVerbPOST);
            request.uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes("{}")) { contentType = "application/json" };
            request.downloadHandler = new DownloadHandlerBuffer();
            await SentomaruUnityWebRequest.SignAsync(sdk, request, operation);
            var send = request.SendWebRequest();
            while (!send.isDone) await Task.Yield();
            Debug.Log("SentomaruIntegration request status " + request.responseCode);
        }
        catch (SentomaruException e)
        {
            Debug.Log("SentomaruIntegration sign FAIL " + SentomaruIntegrationFlow.Classify(e.Code) + " " + e.Code);
        }
    }

    private async Task<EnrollmentChallenge> FetchChallenge()
    {
        using var request = new UnityWebRequest(challengeUrl, UnityWebRequest.kHttpVerbPOST);
        request.uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes("{}")) { contentType = "application/json" };
        request.downloadHandler = new DownloadHandlerBuffer();
        var send = request.SendWebRequest();
        while (!send.isDone) await Task.Yield();
        if (request.result != UnityWebRequest.Result.Success) throw new SentomaruException("ChannelError", "challenge request failed");
        var body = JsonUtility.FromJson<ChallengeResponse>(request.downloadHandler.text);
        return EnrollmentChallenge.FromBackendResponse(body.challengeId, body.challenge, body.attestationChallenge, DateTimeOffset.Parse(body.expiresAt));
    }
}
