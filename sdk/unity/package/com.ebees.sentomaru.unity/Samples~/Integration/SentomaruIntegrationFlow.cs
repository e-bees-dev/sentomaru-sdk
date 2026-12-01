#nullable enable
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Sentomaru.Hybrid;
using Sentomaru.Unity;

namespace Sentomaru.Unity.Samples.Integration
{
    public enum FlowStep { Platform, Initialize, State, Enroll }

    /// <summary>How a game should treat a failure. The bridge adds no retry and no default (hybrid-bridge-v1): the game decides.</summary>
    public enum ErrorClass
    {
        None,
        /// <summary>Transient: the channel or the call was cut. Trying again later is reasonable.</summary>
        Retry,
        /// <summary>The app's own setup is wrong (host not allowed, bad argument, not initialized, no Activity). Retrying does not help; fix the setup.</summary>
        Configuration,
        /// <summary>The platform has no native bridge (Editor, desktop, WebGL). Nothing was faked and nothing ran.</summary>
        UnsupportedPlatform,
        /// <summary>An SDK error with its own stable code (enrollment refused, key unavailable, ...). Forwarded as is; show or log the code.</summary>
        Refused,
    }

    /// <summary>The result of <see cref="SentomaruIntegrationFlow.PrepareAsync"/>: step names, outcomes and codes only. Never a signal, session id, key or token.</summary>
    public sealed class FlowReport
    {
        public List<string> Log { get; } = new List<string>();
        public bool Ready { get; internal set; }
        public string? State { get; internal set; }
        public FlowStep? FailedAt { get; internal set; }
        public string? ErrorCode { get; internal set; }
        public ErrorClass Error { get; internal set; }
        /// <summary>True when the key was invalidated: the flow stops and leaves the decision (reset and enroll again, or warn) to the game.</summary>
        public bool NeedsAttention { get; internal set; }
    }

    public sealed class FlowConfig
    {
        public string Organization = "";
        public string App = "";
        public string Environment = "";
        public string EnrollmentUrl = "";
        public string AllowedHost = "";
    }

    /// <summary>
    /// The mechanics of the Integration sample, free of the Unity engine so they run in any test runner: initialize, read the state, and
    /// enroll with a challenge the game's own backend issues when the installation is not enrolled. Signing a request is done afterwards
    /// with <c>SentomaruUnityWebRequest.SignAsync</c> (see SentomaruIntegration.cs). The "evaluate" and "bind session" calls of the
    /// Sentomaru API are server endpoints your backend calls; they are not methods of this bridge.
    /// </summary>
    public static class SentomaruIntegrationFlow
    {
        public static ErrorClass Classify(string? code)
        {
            switch (code)
            {
                case null: case "": return ErrorClass.None;
                case "ChannelError": case "Cancelled": return ErrorClass.Retry;
                case "ConfigurationError": case "InvalidArgument": case "InvalidRequest:PARAMS": case "NotInitialized": case "AssetNotFound": case "NoActivity":
                    return ErrorClass.Configuration;
                default: return ErrorClass.Refused;
            }
        }

        /// <param name="runtimePlatform"><c>Application.platform.ToString()</c>.</param>
        /// <param name="getChallenge">Asks the game's backend for an enrollment challenge. Called only when the installation needs one.</param>
        public static async Task<FlowReport> PrepareAsync(SentomaruSdk sdk, string runtimePlatform, FlowConfig config,
            Func<CancellationToken, Task<EnrollmentChallenge>> getChallenge, CancellationToken cancellationToken = default)
        {
            if (sdk is null) throw new ArgumentNullException(nameof(sdk));
            if (config is null) throw new ArgumentNullException(nameof(config));
            if (getChallenge is null) throw new ArgumentNullException(nameof(getChallenge));
            var report = new FlowReport();
            if (!SentomaruCapabilities.IsSupportedOnRuntimePlatform(runtimePlatform, "initialize"))
            {
                report.Log.Add("platform " + runtimePlatform + ": no native bridge");
                return Fail(report, FlowStep.Platform, "UnsupportedPlatform", ErrorClass.UnsupportedPlatform);
            }
            try
            {
                await sdk.InitializeAsync(config.Organization, config.App, config.Environment, config.EnrollmentUrl, new[] { config.AllowedHost }, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (SentomaruException e) { return Fail(report, FlowStep.Initialize, e.Code); }
            report.Log.Add("initialize OK");

            string state;
            try { state = await sdk.StateAsync(cancellationToken).ConfigureAwait(false); }
            catch (SentomaruException e) { return Fail(report, FlowStep.State, e.Code); }
            report.State = state;
            report.Log.Add("state " + state);

            if (state == "KeyInvalidated")
            {
                report.NeedsAttention = true;
                return report;
            }
            if (state == "NotEnrolled" || state == "EnrollmentRequired")
            {
                try
                {
                    var challenge = await getChallenge(cancellationToken).ConfigureAwait(false);
                    await sdk.EnrollAsync(challenge, cancellationToken: cancellationToken).ConfigureAwait(false);
                }
                catch (SentomaruException e) { return Fail(report, FlowStep.Enroll, e.Code); }
                report.Log.Add("enroll OK");
            }
            report.Ready = true;
            return report;
        }

        private static FlowReport Fail(FlowReport report, FlowStep step, string code, ErrorClass? forced = null)
        {
            report.FailedAt = step;
            report.ErrorCode = code;
            report.Error = forced ?? Classify(code);
            report.Log.Add(step + " FAIL " + code);
            return report;
        }
    }
}
