namespace Sentomaru.AspNetCore;

/// <summary>
/// Client contract for evaluating device and request integrity against Sentomaru.
/// </summary>
public interface ISentomaruClient
{
    /// <summary>
    /// Issues an enrollment challenge for a new installation/device.
    /// </summary>
    Task<SentomaruClientResult<ChallengeResponseDto>> IssueChallengeAsync(
        ChallengeRequestDto request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Forwards and completes an enrollment proof from the client.
    /// </summary>
    Task<SentomaruClientResult<EnrollmentResponseDto>> CompleteEnrollmentAsync(
        EnrollmentEnvelopeDto envelope,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Evaluates the cryptographic proof and policy integrity of a forwarded client request.
    /// </summary>
    Task<SentomaruClientResult<EvaluationResponseDto>> EvaluateAsync(
        EvaluationRequestDto request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// 3.1.0 (J-01f): releases an admitted operation id whose effect this consumer could not apply, so the app's retry
    /// is a first admission again. The filter calls it when a protected action fails. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<bool>> ReleaseOperationAsync(Guid installationId, string operationId,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.1.0 (J-04r): forwards the app's signed grant renewal (the grant lives 10 minutes; renewal needs no new
    /// attestation). Default: not supported, so implementations written before 4.1.0 keep compiling.
    /// </summary>
    Task<SentomaruClientResult<SessionRenewalResponseDto>> RenewSessionAsync(SessionRenewalEnvelopeDto envelope,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<SessionRenewalResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.21.0 (D-26): forwards the app's signed <c>offline_permit</c> request (POST offline-permits): 201 a permit. 403 <c>offline-disabled</c> while the
    /// scope has not turned offline permits on, 409 <c>permit-open</c> while one is open. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<OfflinePermitResponseDto>> IssueOfflinePermitAsync(OfflineChainEnvelopeDto envelope,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<OfflinePermitResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.21.0 (D-26): forwards the app's signed <c>offline_reconcile</c> request (POST offline-permits/reconciliations): 200 the verdict, also when the
    /// chain is rejected. 404 <c>permit-unknown</c>, 410 <c>permit-expired</c>. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<OfflineReconciliationResponseDto>> ReconcileOfflineAsync(OfflineChainEnvelopeDto envelope,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<OfflineReconciliationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.9.0 (D-12b): forwards step 1 of the app's signed reattestation (POST reattestations/challenges): the server
    /// answers the single-use challenge for the app's ephemeral key. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<ReattestationChallengeResponseDto>> IssueReattestationChallengeAsync(
        ReattestationEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<ReattestationChallengeResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.9.0 (D-12b): forwards step 2 (POST reattestations): the ephemeral key, its Key Attestation chain and the
    /// challenge id. The result is advisory: the next evaluation reads it. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<ReattestationResponseDto>> ReattestAsync(
        ReattestationEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<ReattestationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.19.0 (D-25): forwards the app's signed <c>tx_key_challenge</c> (POST transaction-keys/challenges): 201 a new challenge, 200 the
    /// live one; 429 after 8 in 24 h with <see cref="SentomaruClientResult{T}.RetryAfterSeconds"/>. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<TransactionKeyChallengeResponseDto>> CreateTransactionKeyChallengeAsync(
        TransactionKeyEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<TransactionKeyChallengeResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.19.0 (D-25): forwards the app's signed <c>tx_key_enroll</c> (POST transaction-keys). 422 <c>user-auth-not-proven</c> carries its
    /// reason in <see cref="SentomaruClientResult{T}.AttestationReason"/> (the challenge is not consumed); 503 <c>verifier-unavailable</c>
    /// may be retried. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<TransactionKeyEnrollmentResponseDto>> EnrollTransactionKeyAsync(
        TransactionKeyEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<TransactionKeyEnrollmentResponseDto>.Failure(501, "not-implemented"));

    /// <summary>4.19.0 (D-25): forwards the app's signed <c>tx_key_status</c> (POST transaction-keys/status). Default: not supported.</summary>
    Task<SentomaruClientResult<TransactionKeyStatusResponseDto>> GetTransactionKeyStatusAsync(
        TransactionKeyEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<TransactionKeyStatusResponseDto>.Failure(501, "not-implemented"));

    /// <summary>4.19.0 (D-25): forwards the app's signed <c>tx_key_revoke</c> (POST transaction-keys/revocations): 204, also when there was
    /// no key. Default: not supported.</summary>
    Task<SentomaruClientResult<bool>> RevokeTransactionKeyAsync(
        TransactionKeyEnvelopeDto envelope, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.4.0 (resposta por instalação): the state of an installation of the configured scope (GET installations/{id}):
    /// <c>active</c>, <c>suspended</c> or <c>revoked</c>. For a consumer that enforces the state of an installation it
    /// already verified (a session bound to it) on a request it cannot evaluate, such as a multipart upload the app does
    /// not sign. It is not a proof: it says nothing about who sent the request. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<InstallationStatusDto>> GetInstallationAsync(Guid installationId,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<InstallationStatusDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.12.0 (Fraud F-10): <c>POST fraud/evaluate</c> with the scoped workload credential. Send the installation the request was verified
    /// as with <see cref="SentomaruFraud.WithInstallation(FraudEvaluationRequestDto, Microsoft.AspNetCore.Http.HttpContext)"/>, so
    /// the evaluation can read the boot history; without it the rule has no input. 400 fraud-evaluation-format for a malformed field.
    /// Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<FraudEvaluationResponseDto>> EvaluateFraudAsync(FraudEvaluationRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<FraudEvaluationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.30.0 (#587): <c>POST fraud/outcomes</c> with the scoped workload credential. Submits up to 500 fraud outcome labels
    /// (<c>confirmed_fraud</c>, <c>confirmed_legit</c>, <c>unknown</c>) referencing stored evaluations by <c>evaluationId</c>
    /// or <c>transactionId</c>. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<FraudOutcomeBatchResponseDto>> RecordFraudOutcomesAsync(FraudOutcomeBatchRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<FraudOutcomeBatchResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.16.0 (WS-F): <c>POST web/evaluations</c> with the scoped workload credential: the backend declares the state of web signals it observed and the
    /// scope's active <c>channel: web</c> policy answers, ALWAYS advisory (shadow). Build the body with <see cref="SentomaruWeb.TryBuild"/>. 400
    /// web-evaluation-format, 413 web-evaluation-too-large, 503 store-unavailable. Needs a Sentomaru with migration 0126. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebEvaluationResponseDto>> EvaluateWebAsync(WebEvaluationRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebEvaluationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// Web enforce (contracts/web/web-evaluation-v2.md, decision of 30/11/2026; not published): the same call with the opt-in of <paramref name="options"/>. With
    /// <see cref="WebEvaluationOptions.AcceptEnforce"/> the header <c>Sentomaru-Web-Contract: 2</c> is sent and an enforced challenge answer is accepted
    /// (<see cref="WebEvaluationResponseDto.IsEnforced"/>); the server answers it only when the scope's active web policy is in mode active, an enforced rule matched and the
    /// server switch is on, and answers the advisory v1 shape otherwise. Act on it only with a step the consumer already has, never refuse the operation, and fail open on
    /// every other outcome. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebEvaluationResponseDto>> EvaluateWebAsync(WebEvaluationRequestDto request, WebEvaluationOptions options,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebEvaluationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// Plano 46 / W-B03 (#626, contracts/web/web-presence-v1.md section 5): <c>POST web/presence-credentials/challenges</c>: the registration challenge for
    /// <c>navigator.credentials.create</c>. 404 web-presence-off while the server's flag is off. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebPresenceRegistrationChallengeDto>> CreatePresenceRegistrationChallengeAsync(string subjectRef,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPresenceRegistrationChallengeDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// #626: <c>POST web/presence-credentials</c>: the creation ceremony the page ran. 201 registered, 200 same; 422 web-presence-registration-refused with the server's
    /// reason slug in <see cref="SentomaruClientResult{T}.AttestationReason"/>; 409 web-presence-subject-limit. Nothing is verified here. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebPresenceRegistrationResponseDto>> RegisterPresenceCredentialAsync(WebPresenceRegistrationRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPresenceRegistrationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>#626: <c>POST web/presence-credentials/status</c>: how many credentials the account has and the last use. Default: not supported.</summary>
    Task<SentomaruClientResult<WebPresenceCredentialStatusDto>> GetPresenceCredentialStatusAsync(string subjectRef,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPresenceCredentialStatusDto>.Failure(501, "not-implemented"));

    /// <summary>#626: <c>DELETE web/presence-credentials/{subjectRef}</c>: deletes every credential and pending challenge of the account; the number deleted. Default: not supported.</summary>
    Task<SentomaruClientResult<int>> RevokePresenceCredentialsAsync(string subjectRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<int>.Failure(501, "not-implemented"));

    /// <summary>
    /// #626: <c>POST web/presence-challenges</c>: the transactional challenge bound to (operation, operationId, payloadDigest), with its nonce. Compute
    /// <paramref name="payloadDigest"/> with <see cref="SentomaruWebPresence.PayloadDigest"/> over the exact bytes executed. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebPresenceChallengeDto>> CreatePresenceChallengeAsync(string subjectRef, string operation, string operationId, string payloadDigest,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPresenceChallengeDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.25.0 (W-06, contracts/web/web-session-routes-v1.md): <c>POST web/session-keys</c> with the scoped workload credential: registers the PUBLIC key the
    /// page generated for one session. 201 <c>registered</c>, 200 <c>same</c>; 400 web-key-format, 409 web-session-has-other-key, web-subject-key-limit,
    /// web-session-scope-limit. Advisory channel; needs a Sentomaru with migration 0137. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebSessionKeyResponseDto>> RegisterWebSessionKeyAsync(WebSessionKeyRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebSessionKeyResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.25.0: <c>DELETE web/session-keys/{sessionRef}</c>: removes the session's key and its pending values (logout, data subject request). True when a key
    /// was removed; 404 web-session-key-unknown when there was none. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<bool>> DeleteWebSessionKeyAsync(string sessionRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>4.25.0: <c>POST web/session-nonces</c>: a single-use nonce (5 min) for the next signature of the session. 404 session-key-unknown. Default: not supported.</summary>
    Task<SentomaruClientResult<WebSessionNonceResponseDto>> IssueWebSessionNonceAsync(string sessionRef,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebSessionNonceResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.25.0: <c>POST web/session-proofs</c>: Sentomaru checks the signed request the backend forwards (build it with <see cref="SentomaruWebSession.ProofFrom"/>)
    /// and spends the nonce. The answer is advisory; an answer without <c>advisory: true</c> and a state is 502 invalid-response. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebSessionProofResponseDto>> CheckWebSessionProofAsync(WebSessionProofRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebSessionProofResponseDto>.Failure(501, "not-implemented"));

    /// <summary>4.27.0 (ExampleBackend#1791): <c>POST web/passkey-challenges</c>: a single-use WebAuthn challenge (5 min) for a registered passkey session. Default: not supported.</summary>
    Task<SentomaruClientResult<WebPasskeyChallengeResponseDto>> IssueWebPasskeyChallengeAsync(string sessionRef,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPasskeyChallengeResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.27.0 (ExampleBackend#1791): <c>POST web/passkey-proofs</c>: Sentomaru checks the WebAuthn assertion and spends the challenge. Advisory; carries <c>userVerified</c>.
    /// An answer without <c>advisory: true</c> and a valid state is 502 invalid-response. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebPasskeyProofResponseDto>> CheckWebPasskeyProofAsync(WebPasskeyProofRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebPasskeyProofResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.41.0 (Plano 46 / W-B04, #631): <c>POST web/dbsc/challenges</c>: a one-use challenge (5 minutes, at most 4 pending per session) for the DBSC registration or
    /// the next refresh of <paramref name="sessionRef"/>. Advisory. 404 web-dbsc-off while the server's DBSC flag is off. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebDbscChallengeResponseDto>> IssueWebDbscChallengeAsync(string sessionRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebDbscChallengeResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.41.0 (#631): <c>POST web/dbsc/registrations</c>: forwards the registration JWT the browser sent; Sentomaru checks it with the key it carries, spends the
    /// challenge and keeps only the public key. Advisory. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebDbscRegistrationResponseDto>> RegisterWebDbscSessionAsync(WebDbscRegistrationRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebDbscRegistrationResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.41.0 (#631): <c>DELETE web/dbsc/sessions/{sessionRef}</c>: removes the session's key and its pending challenges (logout or suppression). True when deleted;
    /// 404 web-session-key-unknown when there was none. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<bool>> DeleteWebDbscSessionAsync(string sessionRef, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.36.0 (Plano 46 / W-B04, #603): <c>POST web/dbsc/refreshes</c>: forwards the DBSC refresh JWT the browser sent; Sentomaru checks it with the session's registered key.
    /// Advisory. With the server's signal switch on, the answer carries <c>WEB_DBSC_BINDING_DOWNGRADE</c> and <c>WEB_DBSC_SESSION_HIJACK</c>: declare them with
    /// <see cref="SentomaruWebSession.WithDbscRefresh"/> and <see cref="SentomaruWebSession.DbscSignals"/>. 404 web-dbsc-off while the server's DBSC flag is off. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebDbscRefreshResponseDto>> RefreshWebDbscSessionAsync(WebDbscRefreshRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebDbscRefreshResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.27.0 (W-12, ExampleBackend#1791): <c>POST web/reauth-checks</c>: asks whether the session's passkey passed a UV-verified assertion within <paramref name="maxAgeSeconds"/>.
    /// Advisory (<c>satisfied</c> or <c>required</c>); needs migration 0200. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<WebReauthCheckResponseDto>> CheckWebReauthStepAsync(string sessionRef, int maxAgeSeconds,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<WebReauthCheckResponseDto>.Failure(501, "not-implemented"));

    /// <summary>
    /// 4.13.0 (fase E): <c>POST consumer/heartbeat</c> with the scoped workload credential: what the consumer says it turned on. Informational; the 204 carries
    /// no body. 400 heartbeat-format, 404 scope-unknown, 429 heartbeat-instance-limit. Default: not supported.
    /// </summary>
    Task<SentomaruClientResult<bool>> SendHeartbeatAsync(ConsumerHeartbeatDto heartbeat, CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>E-06: binds the hash of the user's IdP token to a live grant (the Sentomaru session bindings contract). Default: not supported.</summary>
    Task<SentomaruClientResult<SessionBindingResponseDto>> BindSessionAsync(SessionBindingRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<SessionBindingResponseDto>.Failure(501, "not-implemented"));

    /// <summary>E-06 (IDP-02): replaces the bound hash after an IdP refresh, without a new attestation. Default: not supported.</summary>
    Task<SentomaruClientResult<SessionBindingResponseDto>> RotateSessionBindingAsync(SessionBindingRotationRequestDto request,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<SessionBindingResponseDto>.Failure(501, "not-implemented"));

    /// <summary>E-06: erases the binding of the grant's installation (data subject request). Default: not supported.</summary>
    Task<SentomaruClientResult<bool>> ClearSessionBindingAsync(Guid grantSessionId,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(SentomaruClientResult<bool>.Failure(501, "not-implemented"));

    /// <summary>
    /// Revokes an active session in Sentomaru.
    /// </summary>
    Task<SentomaruClientResult<bool>> RevokeSessionAsync(
        Guid sessionId,
        string reason = "consumer-revocation",
        CancellationToken cancellationToken = default);
}
