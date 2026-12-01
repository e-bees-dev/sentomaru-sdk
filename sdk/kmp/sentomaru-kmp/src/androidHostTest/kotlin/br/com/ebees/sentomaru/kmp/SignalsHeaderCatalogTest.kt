package br.com.ebees.sentomaru.kmp

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class SignalsHeaderCatalogTest {
    @Test
    fun catalogVersionIsTheOneOfTheContract() {
        var dir: File? = File("").absoluteFile
        var catalog: File? = null
        while (dir != null && catalog == null) {
            File(dir, "contracts/sdk/signals-catalog-v1.json").takeIf { it.isFile }?.let { catalog = it }
            dir = dir.parentFile
        }
        val text = assertNotNull(catalog, "signals-catalog-v1.json not found above the module").readText()
        val version = Regex("\"version\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
        assertEquals(version, SignalsHeader.CATALOG_VERSION)
    }
}
