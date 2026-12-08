package br.com.ebees.sentomaru.reactnative

import android.app.Activity
import android.view.MotionEvent
import br.com.ebees.sentomaru.hybrid.ScreenMarks
import br.com.ebees.sentomaru.hybrid.TextBridgeJson
import br.com.ebees.sentomaru.signals.MalwareListStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Plan 44 (hybrid parity): the screen marks and the malware list of the shared Android core (`hybrid-core`'s [ScreenMarks]
 * and `ScreenMarks.screenCall`), the same rules the Flutter plugin applies. Hosted here for the reason [TextBridgeTest]
 * gives: this module's `testDebugUnitTest` is the one the CI runs for shared core logic. A real round trip through
 * `onMethodCall` needs a Looper the JVM stub does not have, so the dispatch is tested through the pure `ScreenMarks.screenCall`.
 */
class ScreenMarksTest {
    private class FakeActivity : Activity()

    /** An instance of an android.jar stub class without running its constructor (no mocking library in this module). */
    private fun <T> allocate(type: Class<T>): T {
        val f = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe").apply { isAccessible = true }
        val unsafe = f.get(null)
        @Suppress("UNCHECKED_CAST")
        return unsafe.javaClass.getMethod("allocateInstance", Class::class.java).invoke(unsafe, type) as T
    }

    private class Recording : ScreenMarks.Platform {
        val calls = mutableListOf<String>()
        var listener: ((MotionEvent) -> Unit)? = null
        var forwarded = 0
        override fun secure(activity: Activity, on: Boolean) { calls += "secure=$on" }
        override fun tap(activity: Activity, onTouch: (MotionEvent) -> Unit): Any { calls += "tap"; listener = onTouch; return "h" }
        override fun untap(activity: Activity, handle: Any) { calls += "untap" }
        override fun enableBehavior(activity: Activity) { calls += "behavior" }
        override fun forward(event: MotionEvent) { forwarded++ }
    }

    @Test fun touchesGoToTheMonitorsOnlyWhileAScreenIsMarked() {
        val p = Recording()
        val screens = ScreenMarks(p)
        screens.attach(allocate(FakeActivity::class.java))
        assertEquals(emptyList<String>(), p.calls) // nothing before a mark: an unmarked app is never touched
        screens.mark("checkout", secure = true)
        assertEquals(listOf("behavior", "tap", "secure=true"), p.calls)
        val event = allocate(MotionEvent::class.java)
        p.listener!!(event)
        assertEquals(1, p.forwarded)
        screens.unmark("checkout")
        p.listener!!(event)
        assertEquals(1, p.forwarded) // unmarked: the tap stays installed but forwards nothing
        assertEquals("secure=false", p.calls.last())
        screens.detach()
        assertEquals("untap", p.calls.last())
    }

    @Test fun marksMadeBeforeTheActivityApplyWhenItAttachesAndSurviveANewActivity() {
        val p = Recording()
        val screens = ScreenMarks(p)
        screens.mark("checkout", secure = true)
        assertEquals(emptyList<String>(), p.calls)
        screens.attach(allocate(FakeActivity::class.java))
        assertEquals(listOf("behavior", "tap", "secure=true"), p.calls)
        p.calls.clear()
        screens.attach(allocate(FakeActivity::class.java)) // the host resumed another Activity: the old one is released first
        assertEquals(listOf("untap", "secure=false", "behavior", "tap", "secure=true"), p.calls)
    }

    @Test fun theCoreRefusesABadScreenIdOrListAndAcceptsTheKeyAsBytesOrCanonicalBase64() {
        val screens = ScreenMarks(Recording())
        val bad = ScreenMarks.screenCall(screens, "markScreen", { if (it == "screen") "Checkout!" else null })!!
        assertEquals("Invalid screen id", bad.exceptionOrNull()!!.message)
        assertTrue(ScreenMarks.screenCall(screens, "markScreen", { if (it == "screen") "checkout" else null })!!.isSuccess)
        assertEquals(setOf("checkout"), screens.markedIds())
        assertTrue(ScreenMarks.screenCall(screens, "unmarkScreen", { if (it == "screen") "checkout" else null })!!.isSuccess)
        assertEquals(emptySet<String>(), screens.markedIds())
        val store = MalwareListStore()
        for (key in listOf<Any>(ByteArray(4), "AAAAAA==")) {
            val refused = ScreenMarks.screenCall(screens, "updateMalwareList", { mapOf("json" to "{}", "publicKey" to key)[it] }, store)!!
            assertEquals("Malware list refused", refused.exceptionOrNull()!!.message)
        }
        val notCanonical = ScreenMarks.screenCall(screens, "updateMalwareList", { mapOf("json" to "{}", "publicKey" to "AAAAAA=")[it] }, store)!!
        assertEquals("Invalid malware list call", notCanonical.exceptionOrNull()!!.message)
        assertNull(store.current())
        assertNull(ScreenMarks.screenCall(screens, "collectSignals", { null }))
    }

    @Test fun theTextChannelDecodesThePublicKeyAsBytes() {
        val args = TextBridgeJson.arguments("""{"json":"{}","publicKey":"AP8Q"}""")
        assertEquals(listOf<Byte>(0, -1, 16), (args["publicKey"] as ByteArray).toList())
        assertThrows(IllegalArgumentException::class.java) { TextBridgeJson.arguments("""{"publicKey":"AP8Q "}""") }
    }
}
