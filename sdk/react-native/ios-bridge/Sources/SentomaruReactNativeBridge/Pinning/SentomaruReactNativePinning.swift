import SentomaruHybridCore

// G14 (#754): the iOS pinning moved to SentomaruHybridCore (shared with Capacitor and Cordova); the React Native names
// stay, so `SentomaruReactNativePinning.install(profileSectionJson:)` and `sessionConfiguration()` keep working for an app
// that imports only this module.
public typealias SentomaruReactNativePinning = SentomaruHybridPinning
public typealias SentomaruPinnedURLProtocol = SentomaruHybridCore.SentomaruPinnedURLProtocol
public typealias SentomaruPinningRefusedError = SentomaruHybridCore.SentomaruPinningRefusedError
