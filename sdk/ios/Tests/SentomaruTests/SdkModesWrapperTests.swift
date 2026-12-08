import XCTest
@testable import Sentomaru

/// Plano 43, lacuna 8: `sdkModes.sdk` names the wrapper (`sentomaru_ios+<wrapper>`) from a closed list.
final class SdkModesWrapperTests: XCTestCase {
    private func config(_ wrapper: String?) throws -> SentomaruConfig {
        try SentomaruConfig(organization: "acme", app: "field", environment: "prod", allowedHosts: ["api.example.com"],
                            enrollmentUrl: "https://api.example.com/enroll", wrapper: wrapper)
    }

    func testNativeAppKeepsTheNativeName() throws {
        XCTAssertTrue(SdkModesJson.encode(try config(nil)).contains("\"sdk\":\"sentomaru_ios\","))
    }

    func testEachWrapperOfTheClosedListIsDeclared() throws {
        XCTAssertEqual(SentomaruConfig.wrappers, ["flutter", "react_native", "unity", "kmp", "capacitor", "cordova"])
        for name in SentomaruConfig.wrappers {
            XCTAssertTrue(SdkModesJson.encode(try config(name)).contains("\"sdk\":\"sentomaru_ios+\(name)\","), name)
        }
    }

    func testAWrapperOutsideTheListIsRefused() {
        for bad in ["Flutter", "maui", "", "flutter+x"] {
            XCTAssertThrowsError(try config(bad), bad)
        }
    }
}
