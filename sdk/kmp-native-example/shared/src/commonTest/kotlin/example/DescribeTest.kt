package example

import kotlin.test.Test
import kotlin.test.assertEquals

class DescribeTest {
    @Test fun okWithoutSession() = assertEquals("state=NotEnrolled session=none", describe(IntegrityOutcome.Ok("NotEnrolled", null)))

    @Test fun failedKeepsTheNativeCode() = assertEquals("error=Unsupported:APP_ATTEST", describe(IntegrityOutcome.Failed("Unsupported:APP_ATTEST")))
}
