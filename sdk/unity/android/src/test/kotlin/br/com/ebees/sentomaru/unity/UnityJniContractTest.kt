package br.com.ebees.sentomaru.unity

import android.content.Context
import br.com.ebees.sentomaru.hybrid.SentomaruTextBridge
import br.com.ebees.sentomaru.hybrid.TextBridgeJson
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * What the Unity C# adapter (`Runtime/Android/AndroidTextTransport.cs`) calls through JNI must still exist here, byte for byte:
 * the class name, the one-argument `Context` constructor, and `call(String, String, long): String` (the adapter does not call `shutdown()`). The C# side
 * names them as string literals, so a rename in `sdk/hybrid-core` compiles and passes everywhere else and breaks only on a
 * device. This test reads the literals out of the C# file and reflects on the compiled class.
 *
 * Not tested here (needs a device or Robolectric): a real `call()` round trip, which depends on the main looper. The generic
 * text-channel logic itself (`TextBridgeJson`) is tested in depth in the React Native module; two smoke checks below keep this
 * module from compiling it wrongly.
 */
class UnityJniContractTest {
    private val adapter: String = listOf("../package/com.ebees.sentomaru.unity/Runtime/Android/AndroidTextTransport.cs")
        .map(::File).first { it.isFile }.readText()

    @Test fun theBridgeClassNamedByTheCSharpAdapterIsTheOneCompiledHere() {
        val name = Regex("""BridgeClass\s*=\s*"([^"]+)"""").find(adapter)!!.groupValues[1]
        assertEquals(SentomaruTextBridge::class.java.name, name)
        assertEquals(name, Class.forName(name).name)
    }

    @Test fun theConstructorAndMethodsTheAdapterCallsExist() {
        val bridge = SentomaruTextBridge::class.java
        assertNotNull(bridge.getConstructor(Context::class.java)) // new AndroidJavaObject(BridgeClass, context)
        val method = Regex("""_bridge\.Call<string>\("([^"]+)"""").find(adapter)!!.groupValues[1]
        val call = bridge.getMethod(method, String::class.java, String::class.java, Long::class.javaPrimitiveType)
        assertEquals(String::class.java, call.returnType)
        // Plan 44: `_bridge.Call("attachScreens", activity)` attaches the player's Activity to the screen marks.
        val attach = Regex("""_bridge\.Call\("([^"]+)", activity\)""").find(adapter)!!.groupValues[1]
        assertNotNull(bridge.getMethod(attach, android.app.Activity::class.java))
    }

    @Test fun theTextRepliesKeepTheTwoShapesTheCSharpReaderTells() {
        val success = JSONObject(TextBridgeJson.successReply(byteArrayOf(0, -1, 16)))
        val error = JSONObject(TextBridgeJson.errorReply("ChannelError", "timeout"))
        assertEquals("AP8Q", success.getString("value"))
        assertTrue(success.has("value") && !success.has("code"))
        assertTrue(error.has("code") && error.has("message") && !error.has("value"))
    }

    /**
     * F1 (decision of 30/11/2026): the plain fallback is Android's `SentomaruSealed` option, and the Unity layer wires no
     * `SealedReader` (`sealed*` answers `ConfigurationError`), so it has no fallback to refuse. This guards that it stays so:
     * the adapter builds the bridge with the one-argument constructor and never names a sealed reader. Whoever wires one
     * must route it through `SentomaruSealed` (which refuses `true` in a release build) and revisit this test.
     */
    @Test fun theUnityLayerWiresNoSealedReaderSoItHasNoPlainFallback() {
        assertTrue(!adapter.contains("SealedReader") && !adapter.contains("SentomaruSealed") && !adapter.contains("allowPlainFallback"))
        val ctors = SentomaruTextBridge::class.java.constructors
        assertTrue(ctors.any { it.parameterTypes.contentEquals(arrayOf<Class<*>>(Context::class.java)) }) // what the adapter calls: sealed = null
    }
}
