using System.Collections;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Sentomaru.Hybrid;
using Sentomaru.Unity;
using UnityEngine;
using UnityEngine.Networking;
using UnityEngine.TestTools;

namespace Sentomaru.Unity.Tests
{
    /// <summary>
    /// PlayMode tests (Test Runner > PlayMode): what depends on Unity's player loop and its SynchronizationContext, which EditMode cannot show.
    /// In the Editor the platform has no native bridge, so these use a fake native layer; the real transports need a device.
    /// </summary>
    public class SentomaruPlayModeTests
    {
        private sealed class SigningFake : INativeSentomaru
        {
            public int ManagedThreadAtSign;
            public bool CompleteOnAPoolThread;   // what a JNI/native reply does on a device
            public Task<object> CallAsync(string method, IReadOnlyDictionary<string, object> args, CancellationToken cancellationToken = default)
            {
                if (method == "sign")
                {
                    ManagedThreadAtSign = Thread.CurrentThread.ManagedThreadId;
                    if (CompleteOnAPoolThread)
                        return Task.Run<object>(async () => { await Task.Delay(30).ConfigureAwait(false); return new Dictionary<string, object> { ["signature"] = "sig1=:abc:" }; });
                    return Task.FromResult<object>(new Dictionary<string, object> { ["signature"] = "sig1=:abc:" });
                }
                return Task.FromResult<object>(null);
            }
        }

        private static IEnumerator Wait(Task task)
        {
            while (!task.IsCompleted) yield return null;
            task.GetAwaiter().GetResult();
        }

        [UnityTest]
        public IEnumerator InPlayModeInTheEditorThePlatformHasNoNativeBridgeAndTheCallFailsCleanly()
        {
            Assert.IsTrue(Application.isPlaying);
            var native = SentomaruUnity.CreateNative();
            Assert.IsInstanceOf<UnsupportedPlatformNativeSentomaru>(native);
            var task = native.CallAsync("state", new Dictionary<string, object>());
            while (!task.IsCompleted) yield return null;
            Assert.IsTrue(task.IsFaulted);
            Assert.AreEqual("ChannelError", ((SentomaruException)task.Exception.InnerException).Code);
        }

        [UnityTest]
        public IEnumerator SignAsyncAttachesTheHeadersOnTheMainThreadThroughThePlayerLoop()
        {
            var mainThread = Thread.CurrentThread.ManagedThreadId;
            var fake = new SigningFake();
            using (var request = new UnityWebRequest("https://api.example.invalid/play", UnityWebRequest.kHttpVerbPOST))
            {
                request.uploadHandler = new UploadHandlerRaw(new byte[] { 9 });
                yield return Wait(SentomaruUnityWebRequest.SignAsync(new SentomaruSdk(fake), request, "play.start"));
                Assert.AreEqual("sig1=:abc:", request.GetRequestHeader("signature"));
            }
            // The helper does not capture the context itself: it is the caller's await that returns to the main thread. Here the test body is
            // on the main thread after the wait, so SetRequestHeader (a UnityEngine call) did not throw.
            Assert.AreEqual(mainThread, Thread.CurrentThread.ManagedThreadId);
        }

        [UnityTest]
        public IEnumerator SignAsyncAttachesTheHeadersOnTheMainThreadEvenWhenTheNativeReplyArrivesOnAPoolThread()
        {
            // On an Android device (28/11/2026) SignAsync threw UnityException: the native reply completes off the main thread and the helper's
            // ConfigureAwait(false) left SetRequestHeader running there.
            var fake = new SigningFake { CompleteOnAPoolThread = true };
            using (var request = new UnityWebRequest("https://api.example.invalid/play", UnityWebRequest.kHttpVerbPOST))
            {
                request.uploadHandler = new UploadHandlerRaw(new byte[] { 9 });
                yield return Wait(SentomaruUnityWebRequest.SignAsync(new SentomaruSdk(fake), request, "play.start"));
                Assert.AreEqual("sig1=:abc:", request.GetRequestHeader("signature"));
            }
        }

        [UnityTest]
        public IEnumerator ReattestationRunIfDueIsANoOpOnTheEditorPlatform()
        {
            var native = new SigningFake();
            var task = SentomaruReattestation.RunIfDueAsync(new SentomaruSdk(native), Application.platform.ToString());
            while (!task.IsCompleted) yield return null;
            Assert.AreEqual(ReattestationOutcome.Unsupported, task.Result.Outcome);
        }
    }
}
