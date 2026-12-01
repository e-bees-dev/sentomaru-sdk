using System;
using System.Collections.Generic;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// The challenge the app's backend issued, in the shape the shared Kotlin/Swift bridge decodes
    /// (<c>SentomaruBridge.parseChallenge</c>, <c>HybridBridge.enrollmentArguments</c>). A bare string is never valid:
    /// the native bridge refuses it. Map the backend's response as <c>challengeId</c> to <see cref="Id"/>,
    /// <c>challenge</c> to <see cref="Token"/>, <c>attestationChallenge</c> to <see cref="AttestationChallengeB64"/>
    /// and <c>expiresAt</c> to <see cref="ExpiresAtEpochMs"/> (or use <see cref="FromBackendResponse"/>).
    /// </summary>
    public sealed class EnrollmentChallenge
    {
        public EnrollmentChallenge(string id, string token, long expiresAtEpochMs, string attestationChallengeB64)
        {
            Id = id ?? throw new ArgumentNullException(nameof(id));
            Token = token ?? throw new ArgumentNullException(nameof(token));
            AttestationChallengeB64 = attestationChallengeB64 ?? throw new ArgumentNullException(nameof(attestationChallengeB64));
            ExpiresAtEpochMs = expiresAtEpochMs;
        }

        public string Id { get; }
        public string Token { get; }
        public long ExpiresAtEpochMs { get; }
        public string AttestationChallengeB64 { get; }

        /// <summary>Builds the challenge from the fields of the backend's <c>POST /integrity/challenges</c> response.</summary>
        public static EnrollmentChallenge FromBackendResponse(string challengeId, string challenge, string attestationChallenge, DateTimeOffset expiresAt)
            => new EnrollmentChallenge(challengeId, challenge, expiresAt.ToUnixTimeMilliseconds(), attestationChallenge);

        internal IReadOnlyDictionary<string, object?> ToArgument() => new Dictionary<string, object?>
        {
            ["id"] = Id, ["token"] = Token, ["expiresAtEpochMs"] = ExpiresAtEpochMs, ["attestationChallengeB64"] = AttestationChallengeB64,
        };
    }
}
