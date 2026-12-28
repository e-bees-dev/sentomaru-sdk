package br.com.ebees.sentomaru.reactnative

import br.com.ebees.sentomaru.hybrid.BridgeCall
import br.com.ebees.sentomaru.hybrid.SentomaruBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Plan 44: the `bool` options of `collectSignalsSnapshot` in the shared Android core. */
class SnapshotFlagsTest {
    private fun call(args: Map<String, Any?>) = object : BridgeCall {
        override val method = "collectSignalsSnapshot"
        @Suppress("UNCHECKED_CAST") override fun <T> argument(key: String): T? = args[key] as T?
    }

    private fun ids(args: Map<String, Any?>) =
        SentomaruBridge.signalsCollector(SentomaruBridge.snapshotFlags(call(args))!!, null, null).detectors.map { it.capabilityId }

    @Test fun virtualizedReachesTheContainerDetector() {
        assertEquals(ids(emptyMap()) + "app_virtualized", ids(mapOf("virtualized" to true)))
        assertEquals(ids(emptyMap()), ids(mapOf("virtualized" to false, "screen" to null)))
    }

    @Test fun aValueThatIsNotABooleanIsRefused() {
        for (key in listOf("rasp", "session", "screen", "virtualized")) {
            for (bad in listOf<Any>("true", 1, 1.0, emptyMap<String, Any>())) {
                assertNull("$key=$bad", SentomaruBridge.snapshotFlags(call(mapOf(key to bad))))
            }
        }
    }
}
