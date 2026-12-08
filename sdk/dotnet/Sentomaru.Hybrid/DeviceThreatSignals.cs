using System;
using System.Collections.Generic;
using System.Linq;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// Plano 44: the app's own package lists for the Android threat detectors of <c>collectSignalsSnapshot</c>
    /// (<c>a11y_risk</c>, <c>overlay</c>, <c>ime_untrusted</c>, <c>synthetic_input</c>, <c>known_malware</c>). Package names
    /// stay in the app, never in a <c>detail</c>. The iOS core ignores it: iOS has none of these detectors. The signals are
    /// client-observed and evadable, never a verdict.
    /// </summary>
    public sealed class DeviceThreatSignals
    {
        public DeviceThreatSignals(IReadOnlyList<string> riskyAccessibilityPackages, IReadOnlyList<string> knownInputMethodPackages)
        {
            RiskyAccessibilityPackages = (riskyAccessibilityPackages ?? throw new ArgumentNullException(nameof(riskyAccessibilityPackages))).ToArray();
            KnownInputMethodPackages = (knownInputMethodPackages ?? throw new ArgumentNullException(nameof(knownInputMethodPackages))).ToArray();
        }

        /// <summary>Accessibility services the app treats as risky when enabled.</summary>
        public IReadOnlyList<string> RiskyAccessibilityPackages { get; }

        /// <summary>Input methods the app knows; any other enabled one is <c>ime_untrusted</c>.</summary>
        public IReadOnlyList<string> KnownInputMethodPackages { get; }

        internal IReadOnlyDictionary<string, object?> ToArgument() => new Dictionary<string, object?>
        {
            ["riskyAccessibilityPackages"] = RiskyAccessibilityPackages, ["knownInputMethodPackages"] = KnownInputMethodPackages,
        };
    }
}
