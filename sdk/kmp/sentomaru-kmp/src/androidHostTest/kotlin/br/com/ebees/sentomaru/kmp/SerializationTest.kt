package br.com.ebees.sentomaru.kmp

import br.com.ebees.sentomaru.hybrid.EnrollmentTransport
import br.com.ebees.sentomaru.signals.SignalObservation as NativeObservation
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import br.com.ebees.sentomaru.sdk.SentomaruClient as NativeClient

/** K6 finding 7: calls on one client run one at a time and in arrival order (the bridge's single-thread queue), `reset` and `collectSignals` included. */
class SerializationTest {
    private val common = SentomaruConfig("org", "app", "hml", setOf("consumer.example"), "https://consumer.example/enroll")

    @Test fun callsRunOneAtATimeInArrivalOrderAndResetDoesNotJumpTheQueue() {
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val firstEntered = CountDownLatch(1)
        val release = CountDownLatch(1)
        var calls = 0
        val executor = Executors.newFixedThreadPool(4)
        val dispatcher = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        try {
            val native = NativeClient(common.toNative(), NoKeys, MemoryStore())
            val signals: () -> List<NativeObservation> = {
                val n = ++calls
                events += "signals$n:start"
                if (n == 1) { firstEntered.countDown(); release.await(5, TimeUnit.SECONDS) }
                events += "signals$n:end"
                emptyList()
            }
            val client = AndroidSentomaruClient(native, EnrollmentTransport(setOf("consumer.example")), signals, dispatcher = dispatcher)
            runBlocking {
                val first = async(executor.asCoroutineDispatcher(), CoroutineStart.DEFAULT) { client.collectSignals() }
                firstEntered.await(5, TimeUnit.SECONDS)
                val second = async(executor.asCoroutineDispatcher()) { client.collectSignals() }
                val reset = async(executor.asCoroutineDispatcher()) { client.reset(); events += "reset:done" }
                Thread.sleep(200)  // the later calls had time to start if the queue let them
                assertEquals(listOf("signals1:start"), events.toList(), "nothing may run while the first call holds the queue")
                release.countDown()
                awaitAll(first, second, reset)
            }
            val order = events.toList()
            assertEquals("signals1:start", order[0])
            assertEquals("signals1:end", order[1])
            // the second collect and the reset come after the first ends, never interleaved with it
            assertEquals(setOf("signals2:start", "signals2:end", "reset:done"), order.drop(2).toSet())
        } finally {
            executor.shutdownNow()
            dispatcher.close()
        }
    }
}
