#if UNITY_ANDROID && !UNITY_EDITOR
#nullable enable
using System;
using UnityEngine;

namespace Sentomaru.Unity
{
    /// <summary>
    /// The transport of <c>TextChannelNativeSentomaru</c> on Android: <c>SentomaruTextBridge.call(method, argsJson, timeoutMs)</c>
    /// (sdk/hybrid-core) through <c>AndroidJavaObject</c>. <see cref="Call"/> blocks and runs on a pool thread (the text channel
    /// guarantees that), so the thread is attached to the JVM around the call. Created on the Unity main thread, once, when
    /// <c>UnityPlayer.currentActivity</c> exists. Not exercised without a device (D22D_UNITY_DESENHO.md, U3).
    /// </summary>
    internal sealed class AndroidTextTransport
    {
        private const string BridgeClass = "br.com.ebees.sentomaru.hybrid.SentomaruTextBridge";
        private readonly AndroidJavaObject _bridge;

        public AndroidTextTransport()
        {
            using (var player = new AndroidJavaClass("com.unity3d.player.UnityPlayer"))
            using (var activity = player.GetStatic<AndroidJavaObject>("currentActivity"))
            using (var context = activity.Call<AndroidJavaObject>("getApplicationContext"))
            {
                _bridge = new AndroidJavaObject(BridgeClass, context);
                // Plan 44: markScreen reads the touches of the player's Activity (Unity has one).
                _bridge.Call("attachScreens", activity);
            }
        }

        public string Call(string method, string argsJson, long timeoutMs)
        {
            AndroidJNI.AttachCurrentThread();
            try { return _bridge.Call<string>("call", method, argsJson, timeoutMs); }
            finally { AndroidJNI.DetachCurrentThread(); }
        }
    }
}
#endif
