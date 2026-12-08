package br.com.ebees.sentomaru.sdk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Plano 43, lacuna 8: `sdkModes.sdk` names the wrapper (`sentomaru_android+<wrapper>`) from a closed list. */
class SdkModesWrapperTest {
    private fun config(wrapper: String?) = SentomaruConfig("acme", "field", "prod", setOf("api.example.com"),
        "https://api.example.com/enroll", wrapper = wrapper)

    @Test
    fun nativeAppKeepsTheNativeName() {
        assertTrue(SdkModesJson.encode(config(null)).contains("\"sdk\":\"sentomaru_android\","))
    }

    @Test
    fun eachWrapperOfTheClosedListIsDeclared() {
        for (name in SentomaruConfig.WRAPPERS)
            assertTrue(SdkModesJson.encode(config(name)).contains("\"sdk\":\"sentomaru_android+$name\","))
        assertEquals(setOf("flutter", "react_native", "unity", "kmp", "capacitor", "cordova"), SentomaruConfig.WRAPPERS)
    }

    @Test
    fun aWrapperOutsideTheListIsRefused() {
        for (bad in listOf("Flutter", "maui", "", "flutter+x"))
            assertThrows(IllegalArgumentException::class.java) { config(bad) }
    }

    @Test
    fun versionMatchesTheReleaseCandidate() {
        assertTrue(SdkModesJson.encode(config(null)).endsWith("\"sdkVersion\":\"${SdkModesJson.SDK_VERSION}\"}"))
    }
}
