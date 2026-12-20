package br.com.ebees.sentomaru.sdk

import java.security.MessageDigest
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

/**
 * G28 (w204): Play Integrity bound to one operation (Sentomaru Play Integrity API contract, "Por operação"). The vector
 * is READ from contracts/api/play-integrity-operation-v1-vector.json, the same file the server test
 * (PlayIntegrityOperationTests) evaluates: the SDK asks Google for exactly the value the server accepts. Google is
 * simulated: a fake issuer records what it was asked and signs nothing real.
 */
class OperationIntegrityTest {
    private val vector: String = listOf("contracts/api/play-integrity-operation-v1-vector.json",
        "../../../contracts/api/play-integrity-operation-v1-vector.json", "../../contracts/api/play-integrity-operation-v1-vector.json")
        .map { java.io.File(it) }.first { it.isFile }.readText()

    private fun text(name: String): String = Regex("\"$name\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").find(vector)!!.groupValues[1]
        .replace("\\n", "\n").replace("\\\"", "\"")

    private val pkg get() = text("packageName")
    private val op get() = text("operationId")
    private val body get() = text("bodyUtf8").toByteArray(Charsets.UTF_8)

    /** Simulated issuer: answers a synthetic token that carries the binding it was asked for (standard or classic). */
    private class SimulatedIssuer(private val kind: String) : IntegrityTokenSource {
        val asked = mutableListOf<String>()
        override fun token(requestHash: String): String { asked += requestHash; return "sim-$kind.$requestHash" }
    }

    /** Simulated verifier: reads the binding back from the synthetic token and compares it with the contract formula. */
    private fun verifies(token: String?, operationId: String, body: ByteArray): Boolean {
        val bound = token?.substringAfter('.') ?: return false
        val digest = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(body))
        val expected = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
            .digest("sentomaru-pi-op-v1\n$pkg\n$operationId\n$digest".toByteArray(Charsets.UTF_8)))
        return bound == expected
    }

    @Test fun theRequestHashIsTheVectorOneTheServerTestAccepts() {
        assertEquals(text("operationDigest"), IntegrityRequestHash.operationDigest(body))
        assertEquals(text("requestHash"), IntegrityRequestHash.forOperation(pkg, op, body))
        assertEquals(text("preimageUtf8"), "${IntegrityRequestHash.OPERATION_LABEL}\n$pkg\n$op\n${text("operationDigest")}")
        val other = text("bodyUtf8").replace("150.00", "1500.00").toByteArray(Charsets.UTF_8)
        assertEquals(text("differentBodyRequestHash"), IntegrityRequestHash.forOperation(pkg, op, other))
        assertEquals(text("differentOperationIdRequestHash"), IntegrityRequestHash.forOperation(pkg, "pix-0002-20261214", body))
    }

    @Test fun standardAndClassicAskForTheSameBindingAndTheSimulatedVerifierAcceptsOnlyThatOperation() {
        for (kind in listOf("standard", "classic")) {
            val issuer = SimulatedIssuer(kind)
            val token = OperationIntegrity(issuer, pkg).token(op, body)
            assertEquals(listOf(text("requestHash")), issuer.asked)
            assertTrue(kind, verifies(token, op, body))
            assertFalse(kind, verifies(token, op, "{}".toByteArray()))
            assertFalse(kind, verifies(token, "pix-0002-20261214", body))
        }
    }

    @Test fun anOperationIdOutsideTheHeaderShapeIsRefusedBeforeGoogleIsAsked() {
        val issuer = SimulatedIssuer("standard")
        for (bad in listOf("short-op-id", "pix_0001_20261214", "pix-0001-20261214\nx", "x".repeat(65)))
            assertThrows(IllegalArgumentException::class.java) { OperationIntegrity(issuer, pkg).token(bad, body) }
        assertTrue(issuer.asked.isEmpty())
    }

    @Test fun anyFailureOrAnUnsafeTokenMeansNoTokenAndInterruptionIsKept() {
        assertNull(OperationIntegrity({ throw IllegalStateException("no Play services") }, pkg).token(op, body))
        assertNull(OperationIntegrity({ null }, pkg).token(op, body))
        assertNull(OperationIntegrity({ "has space" }, pkg).token(op, body))
        try {
            assertNull(OperationIntegrity({ throw InterruptedException() }, pkg).token(op, body))
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }
}
