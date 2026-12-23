package br.com.ebees.sentomaru.eventlab

import android.content.Context
import br.com.ebees.sentomaru.core.SentomaruError
import br.com.ebees.sentomaru.core.SentomaruException
import br.com.ebees.sentomaru.core.SignedMessage
import br.com.ebees.sentomaru.sdk.EnrollmentChallenge
import br.com.ebees.sentomaru.sdk.EnrollmentError
import br.com.ebees.sentomaru.sdk.EnrollmentGrant
import br.com.ebees.sentomaru.sdk.ReattestationAnswer
import br.com.ebees.sentomaru.sdk.RenewedGrant
import br.com.ebees.sentomaru.sdk.SentomaruClient
import br.com.ebees.sentomaru.sdk.SentomaruConfig
import br.com.ebees.sentomaru.sdk.SentomaruReattestation
import br.com.ebees.sentomaru.sdk.transport.SentomaruOperation
import br.com.ebees.sentomaru.sdk.transport.addSentomaru
import br.com.ebees.sentomaru.signals.SignalsCollector
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * A [LabPort] sobre o SDK Android real. O estado de enroll fica no Keystore e no armazenamento do SDK; aqui só há o
 * cliente, o OkHttp com o interceptor do SDK e o transporte do enroll. Nenhum valor é registrado.
 */
class LabSdk(private val context: Context) : LabPort {
    private var cfg: LabConfig? = null
    private var client: SentomaruClient? = null
    private var reattestation: SentomaruReattestation? = null
    private var transport: LabTransport? = null
    private var signedHttp: OkHttpClient? = null
    private val plainHttp: OkHttpClient = baseHttp().build()

    private val attemptCount = java.util.concurrent.atomic.AtomicInteger()
    override fun attempts(): Int = attemptCount.get()
    override fun sessionFingerprint(): String? = sdk().sessionId()?.let { id ->
        java.security.MessageDigest.getInstance("SHA-256").digest(id.toString().toByteArray()).joinToString("") { "%02x".format(it) }.take(12)
    }

    private fun sdk() = client ?: throw LabFailure("nao-inicializado")
    private fun conf() = cfg ?: throw LabFailure("nao-inicializado")

    override fun initialize(config: LabConfig) {
        config.requireHml()
        val c = SentomaruClient.initialize(context, SentomaruConfig(
            organization = config.organization, app = config.app, environment = config.environment,
            allowedHosts = setOf(config.allowedHost), enrollmentUrl = config.enrollmentUrl, renewalUrl = config.renewalUrl))
        cfg = config; client = c
        transport = LabTransport(setOf(config.allowedHost)) { attemptCount.incrementAndGet() }
        reattestation = SentomaruReattestation(c, config.reattestationChallengeUrl, config.reattestationSubmitUrl, Duration.ofSeconds(60))
        signedHttp = baseHttp().addSentomaru(c).addInterceptor { attemptCount.incrementAndGet(); it.proceed(it.request()) }.build()
    }

    override fun state(): String = sdk().state().name
    override fun reenrollmentReason(): String? = sdk().reenrollmentReason()?.name

    override fun fetchChallenge(): LabChallenge {
        val c = conf()
        val req = Request.Builder().url(c.challengeUrl).header("X-Demo-User", c.demoUser)
            .post("{}".toRequestBody(JSON)).build()
        plainHttp.newCall(req).execute().use { r ->
            if (r.code != 201) throw LabFailure("desafio-HTTP-${r.code}")
            return LabChallenge.fromResponse(r.body?.string().orEmpty())
        }
    }

    private fun toSdk(c: LabChallenge) = EnrollmentChallenge(c.id, c.token, Base64.getDecoder().decode(c.attestationChallengeB64),
        Instant.ofEpochMilli(c.expiresAtEpochMs))

    /** Nomes dos campos; de `hardwareStatus` e `attestationStatus` também o valor (enumerações fechadas, não segredo). */
    private fun grantFields(g: EnrollmentGrant) =
        listOf("installationId", "keyId", "sessionId", "hardwareStatus=${g.hardwareStatus}", "attestationStatus=${g.attestationStatus}")

    override fun enroll(challenge: LabChallenge): List<String> =
        grantFields(sdk().enroll(toSdk(challenge)) { transport!!.send(it) })

    override fun rotate(challenge: LabChallenge): List<String> =
        grantFields(sdk().rotate(toSdk(challenge)) { transport!!.send(it) })

    override fun renewSession() {
        val c = sdk(); c.markGrantStale(); c.renew { transport!!.renew(it) }
    }

    override fun reattestationDue(): Boolean = (reattestation ?: throw LabFailure("reatestacao-nao-configurada")).due()

    override fun reattest(): String {
        val r = reattestation ?: throw LabFailure("reatestacao-nao-configurada")
        return r.reattest { transport!!.reattest(it) }.javaClass.simpleName.removePrefix("Reattestation")
    }

    override fun reset() = sdk().reset()

    override fun collectSignals(): Int = SignalsCollector().snapshot(context).observations.size

    override fun snapshot(rasp: Boolean, expectedSigners: List<String>?): List<String> =
        snapshotOf(rasp, expectedSigners).let { snap ->
            val base = listOf("catalogVersion", "collectedAt", "durationMs", "observations=${snap.observations.size}")
            // Com assinatura esperada, mostra o que o SDK concluiu (estado e `result`, códigos fixos; nunca o digest): é o que o servidor recebe.
            val signer = snap.observations.firstOrNull { it.capabilityId == "app_signer_mismatch" }
            if (expectedSigners == null) base
            else base + ("app_signer_mismatch=" + (signer?.let { "${it.state.name}/${it.detail["result"] ?: "-"}" } ?: "ausente"))
        }

    private fun snapshotOf(rasp: Boolean, signers: List<String>?) = collector(rasp, signers).snapshot(context)

    /** Mesmo arranjo do bridge híbrido: padrão + RASP + integridade do app (assinatura esperada) quando pedidos. */
    private fun collector(rasp: Boolean, signers: List<String>?): SignalsCollector {
        if (!rasp && signers == null) return SignalsCollector()
        val detectors = SignalsCollector.defaultDetectors() +
            (if (rasp) SignalsCollector.raspDetectors() else emptyList()) +
            (signers?.let { SignalsCollector.appIntegrityDetectors(it) } ?: emptyList())
        val deadline = when {
            !rasp -> null
            signers != null -> SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.APP_INTEGRITY_BUDGET_MS
            else -> SignalsCollector.RASP_DEADLINE_MS
        }
        return SignalsCollector(detectors = detectors, deadlineMs = deadline)
    }

    /**
     * D-19: mesmas coletas do SDK com o detector de instrumentação nativa (opt-in); só códigos fixos saem. Com prazo, a
     * instrumentação vai primeiro na lista (#849): o coletor roda na ordem dada e o que vem por último é o que estoura.
     */
    override fun d19Probe(runs: Int): List<String> {
        val collector = SignalsCollector(
            detectors = SignalsCollector.instrumentationDetectors() + SignalsCollector.defaultDetectors(),
            deadlineMs = SignalsCollector.RASP_DEADLINE_MS + SignalsCollector.INSTRUMENTATION_BUDGET_MS)
        val tally = java.util.TreeMap<String, Int>()
        val millis = ArrayList<Long>()
        repeat(runs) {
            val t0 = System.nanoTime()
            val snapshot = collector.snapshot(context)
            millis.add((System.nanoTime() - t0) / 1_000_000L)
            for (o in snapshot.observations.filter { it.capabilityId == "root_indicated" || it.capabilityId == "native_instrumentation" }) {
                val detail = o.detail.toSortedMap().entries.joinToString(",") { "${it.key}=${it.value}" }
                tally.merge("${o.capabilityId} ${o.state.name} {$detail}", 1, Int::plus)
            }
        }
        val sorted = millis.sorted()
        return tally.map { "${it.value}x ${it.key}" } +
            "ms min=${sorted.firstOrNull() ?: 0} median=${if (sorted.isEmpty()) 0 else sorted[sorted.size / 2]} max=${sorted.lastOrNull() ?: 0} runs=$runs"
    }

    /** Fabricante, modelo, API e os níveis de segurança da atestação de uma chave de teste local (TEE e StrongBox). */
    override fun deviceInfo(): List<String> {
        val out = ArrayList<String>()
        val strongFeature = context.packageManager.hasSystemFeature("android.hardware.strongbox_keystore")
        out.add("fabricante=${android.os.Build.MANUFACTURER.lowercase().filter { it.isLetterOrDigit() }.take(24)} " +
            "modelo=${android.os.Build.MODEL.filter { it.isLetterOrDigit() || it == '-' || it == '_' }.take(24)} " +
            "api=${android.os.Build.VERSION.SDK_INT} strongbox_feature=$strongFeature debuggable=${(context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0}")
        val pm = context.packageManager
        val hashes = PackageSigning.certHashes(pm, context.packageName)
        val uid = PackageSigning.uidPackages(pm, android.os.Process.myUid())
        out.add("Assinatura app=${if (hashes.isEmpty()) "indisponivel" else hashes.joinToString(",") { PackageSigning.colonHex(it) }} " +
            "uid_pacotes=${uid.size} nomes=${uid.joinToString(",")}")
        out.add(probeKey("TEE", strongBox = false))
        out.add(probeKey("StrongBox", strongBox = true))
        return out
    }

    private fun probeKey(label: String, strongBox: Boolean): String {
        val alias = "sentomaru_lab_probe_" + label.lowercase()
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val spec = android.security.keystore.KeyGenParameterSpec.Builder(alias, android.security.keystore.KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .setDigests(android.security.keystore.KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(java.security.SecureRandom().generateSeed(16))
                .setIsStrongBoxBacked(strongBox)
                .build()
            java.security.KeyPairGenerator.getInstance(android.security.keystore.KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                .apply { initialize(spec) }.generateKeyPair()
            val chain = ks.getCertificateChain(alias).map { it as java.security.cert.X509Certificate }
            val ext = chain.first().getExtensionValue(AttestationLevels.EXTENSION_OID)
                ?: return "Atestação $label sem-extensao chain=${chain.size}"
            val l = AttestationLevels.parse(ext) ?: return "Atestação $label extensao-ilegivel chain=${chain.size}"
            val root = java.security.MessageDigest.getInstance("SHA-256").digest(chain.last().encoded).joinToString("") { "%02x".format(it) }.take(16)
            return "Atestação $label chain=${chain.size} attLevel=${l.attestationLevelName} keyMintLevel=${l.keyMintLevelName} " +
                "attestationVersion=${l.attestationVersion} root16=$root"
        } catch (e: java.security.ProviderException) {
            return "Atestação $label indisponivel ${e.javaClass.simpleName}"
        } catch (e: java.security.GeneralSecurityException) {
            return "Atestação $label indisponivel ${e.javaClass.simpleName}"
        } finally {
            try { ks.deleteEntry(alias) } catch (_: Exception) { /* chave de teste: sem resto */ }
        }
    }

    /**
     * Assinatura esperada de um app saudável: o próprio certificado instalado. Com isso o snapshot das operações normais (E04, E06, E07) leva
     * `app_signer_mismatch` NOT_DETECTED, como em produção, e uma política que cita esse sinal não devolve `SIGNALS_MISSING` (challenge)
     * nas operações sensíveis. O E05 continua mandando um digest errado de propósito. Vazio (sem certificado legível): o sinal não vai.
     */
    private fun ownSigners(): List<String>? = PackageSigning.certHashes(context.packageManager, context.packageName).takeIf { it.isNotEmpty() }

    override fun hasSessionId(): Boolean = sdk().sessionId() != null

    override fun post(request: LabRequest): LabPost {
        val c = conf()
        val op = SentomaruOperation(request.operation,
            signals = if (request.includeSignals) snapshotOf(true, request.wrongSigner ?: ownSigners()) else null)
        val b = Request.Builder().url(request.url).header("X-Demo-User", c.demoUser)
            .tag(SentomaruOperation::class.java, op)
            .post(request.body.toRequestBody(JSON))
        request.operationId?.let { b.header("x-sentomaru-operation-id", it) }
        return exec(signedHttp ?: throw LabFailure("nao-inicializado"), b.build())
    }

    override fun signFrozen(request: LabRequest): LabSigned {
        val c = sdk(); val t = transport ?: throw LabFailure("nao-inicializado")
        try { c.renewIfDue { t.renew(it) } } catch (_: SentomaruException) { /* o servidor decide */ }
        val optional = request.operationId?.let { mapOf("x-sentomaru-operation-id" to it) } ?: emptyMap()
        val body = request.body.toByteArray()
        val signed = c.sign("POST", request.url, request.operation, body, optional)
        return LabSigned(request.url, body, signed.headers)
    }

    override fun sendFrozen(signed: LabSigned, bodyOverride: ByteArray?): LabPost {
        val b = Request.Builder().url(signed.url).header("X-Demo-User", conf().demoUser)
        for ((n, v) in signed.headers) b.header(n, v)
        b.post((bodyOverride ?: signed.body).toRequestBody(JSON))
        return exec(plainHttp, b.build())
    }

    override fun postUnsigned(url: String, body: String): LabPost =
        exec(plainHttp, Request.Builder().url(url).header("X-Demo-User", conf().demoUser).post(body.toRequestBody(JSON)).build())

    private fun exec(http: OkHttpClient, req: Request): LabPost = http.newCall(req).execute().use { r ->
        val text = r.body?.source()?.let { s -> s.request(4096); s.buffer.snapshot().utf8() }
        LabPost(r.code, LabJson.serverCode(text))
    }

    companion object {
        private val JSON = "application/json".toMediaType()
        private fun baseHttp() = OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS)
    }
}

/**
 * Envia o enroll, a renovação e a reatestação já assinados pelo SDK: só https para um host da lista, sem redirecionar,
 * um envio só. Resposta que não é uma concessão válida vira recusa tipada; o corpo do servidor nunca é repetido no log.
 */
class LabTransport(private val allowedHosts: Set<String>, private val onAttempt: () -> Unit = {}) {
    private val http = OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
        .retryOnConnectionFailure(false).connectTimeout(15, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS).build()

    private class Answer(val status: Int, val body: String?, val retryAfter: String?)

    fun send(signed: SignedMessage): EnrollmentGrant {
        val a = exchange(signed)
        return mapGrant(a.status, a.body)
    }

    fun renew(signed: SignedMessage): RenewedGrant {
        val a = exchange(signed)
        val serverCode = if (a.status == 403) LabJson.serverCode(a.body) else null
        if (serverCode == "session-unavailable") throw SentomaruException(EnrollmentError.EnrollmentRequired())
        if (serverCode == "installation-suspended") throw SentomaruException(EnrollmentError.ServerRejected(EnrollmentError.Rejection.SUSPENDED, serverCode))
        if (a.status != 200 || a.body == null) throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.PARAMS))
        return RenewedGrant.parse(a.body)
    }

    fun reattest(signed: SignedMessage): ReattestationAnswer {
        val a = exchange(signed)
        if (a.status !in 100..599) throw IOException("status fora da faixa")
        val retry = a.retryAfter?.trim()?.takeIf { it.length in 1..10 && it.all { c -> c in '0'..'9' } }?.toLong()
        return ReattestationAnswer(a.status, a.body ?: "", retry)
    }

    private fun exchange(signed: SignedMessage): Answer {
        onAttempt()
        val uri = try { java.net.URI(signed.targetUri) } catch (_: Exception) {
            throw SentomaruException(SentomaruError.InvalidRequest(SentomaruError.Reason.TARGET_URI))
        }
        if (uri.scheme != "https" || uri.host !in allowedHosts || uri.rawUserInfo != null) throw SentomaruException(SentomaruError.HostNotAllowed())
        val b = Request.Builder().url(signed.targetUri)
        var contentType = "application/json"
        for ((n, v) in signed.headers) { if (n.equals("content-type", true)) contentType = v; b.header(n, v) }
        b.post(signed.body().toRequestBody(contentType.toMediaType()))
        http.newCall(b.build()).execute().use { r ->
            val text = r.body?.source()?.let { s ->
                s.request(MAX_RESPONSE_BYTES + 1)
                if (s.buffer.size > MAX_RESPONSE_BYTES) null else s.buffer.readUtf8()
            }
            return Answer(r.code, text, r.header("Retry-After"))
        }
    }

    companion object {
        const val MAX_RESPONSE_BYTES = 16L * 1024

        /** Concessão (2xx) ou recusa tipada do servidor; [body] é null quando passou do limite. */
        fun mapGrant(status: Int, body: String?): EnrollmentGrant {
            if (status in 200..299) {
                val m = LabJson.strings(body ?: "")
                return try {
                    EnrollmentGrant(m.getValue("installationId"), m.getValue("keyId"), m.getValue("sessionId"),
                        m.getValue("hardwareStatus"), m.getValue("attestationStatus"))
                } catch (_: NoSuchElementException) { reject(EnrollmentError.Rejection.INVALID, null)
                } catch (_: IllegalArgumentException) { reject(EnrollmentError.Rejection.INVALID, null) }
            }
            val code = LabJson.serverCode(body) ?: ""
            if (status == 401 && code == "predecessor-invalid") throw SentomaruException(EnrollmentError.ReenrollmentRefused())
            reject(rejectionFor(status, code), code.takeIf { it.isNotEmpty() })
        }

        fun rejectionFor(status: Int, code: String): EnrollmentError.Rejection = when {
            status == 403 && code == "installation-suspended" -> EnrollmentError.Rejection.SUSPENDED
            code == "enrollment-revoked" || code == "installation-revoked" -> EnrollmentError.Rejection.REVOKED
            code == "challenge-invalid" || code == "challenge-expired" -> EnrollmentError.Rejection.EXPIRED
            status == 409 && code == "enrollment-conflict" -> EnrollmentError.Rejection.CONFLICT
            status == 429 || code == "rate-limited" -> EnrollmentError.Rejection.RATE_LIMITED
            status >= 500 || code.endsWith("-unavailable") -> EnrollmentError.Rejection.UNAVAILABLE
            else -> EnrollmentError.Rejection.INVALID
        }

        private fun reject(reason: EnrollmentError.Rejection, code: String?): Nothing =
            throw SentomaruException(EnrollmentError.ServerRejected(reason, code))
    }
}
