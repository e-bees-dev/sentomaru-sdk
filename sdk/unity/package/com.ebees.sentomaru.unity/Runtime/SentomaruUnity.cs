#nullable enable
using Sentomaru.Hybrid;
using UnityEngine;

namespace Sentomaru.Unity
{
    /// <summary>
    /// Entry point: picks the adapter of the running platform and puts <see cref="LockingNativeSentomaru"/> in front of it (the
    /// <c>initialize</c> lock of hybrid-bridge-v1, which matters here because any assembly in the player can call the bridge).
    /// Call from the Unity main thread, once, after <c>Application</c> started (on Android the Activity must exist).
    /// Android and iOS device only; every other platform gets <see cref="UnsupportedPlatformNativeSentomaru"/>.
    ///
    /// Not provided in this version: the screen shield (<c>ScreenShieldHost</c> needs the Application's onCreate, which Unity does not
    /// expose), <c>reattest*</c> and <c>sealed*</c> on iOS (the native side answers <c>Unimplemented</c>; see <see cref="SentomaruCapabilities"/>),
    /// TLS pinning for <c>UnityWebRequest</c>.
    /// Plano 43, lacuna 8: <see cref="WrapperDeclaringNativeSentomaru"/> sits under the lock and names the layer (<c>sdkWrapper = "unity"</c>).
    /// </summary>
    public static class SentomaruUnity
    {
        /// <summary>The contract this build speaks (compared with contracts/sdk/hybrid-bridge-v1.json by a test).</summary>
        public const string ContractVersion = "hybrid-bridge-v1";

        public static SentomaruSdk Create() => new SentomaruSdk(CreateNative());

        public static INativeSentomaru CreateNative()
        {
#if UNITY_ANDROID && !UNITY_EDITOR
            var transport = new AndroidTextTransport();
            return new LockingNativeSentomaru(new WrapperDeclaringNativeSentomaru(new TextChannelNativeSentomaru(transport.Call)));
#elif UNITY_IOS && !UNITY_EDITOR
            return new LockingNativeSentomaru(new WrapperDeclaringNativeSentomaru(new TextChannelNativeSentomaru(IosTextTransport.Call)));
#else
            return new UnsupportedPlatformNativeSentomaru(Application.platform.ToString());
#endif
        }
    }
}
