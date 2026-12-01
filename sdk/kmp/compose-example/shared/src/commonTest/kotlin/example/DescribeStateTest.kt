package example

import kotlin.test.Test
import kotlin.test.assertEquals

class DescribeStateTest {
    @Test fun codeIsShownUnchanged() = assertEquals("error=Unsupported:APP_ATTEST", describeState(null, "Unsupported:APP_ATTEST"))

    @Test fun stateIsShown() = assertEquals("state=NotEnrolled", describeState("NotEnrolled", null))
}
