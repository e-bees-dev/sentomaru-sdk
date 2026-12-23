// D-22 (RN iOS): exports SentomaruReactNativeModule (Sources/SentomaruReactNativeBridge) to JS. RCT_EXPORT_MODULE and
// RCT_EXTERN_METHOD are React-Core macros (<React/RCTBridgeModule.h>): this file needs that pod and an Xcode or
// CocoaPods project to compile, which this repository's `swift build`/`swift test` does not have, so it is NOT
// written against or verified by either here. It is not a member of any target in ../Package.swift: nothing here
// builds that file. SelectorCoverageTests reads this file as TEXT and checks every RCT_EXTERN_METHOD selector here
// against contracts/sdk/hybrid-bridge-v1.json, so a method added to one and not the other fails that test.
//
// To use: the CocoaPods twin sdk/SentomaruReactNativeBridge.podspec compiles this file and the Swift sources together
// (the lab app, sdk/react-native/app/ios, links it with `pod 'SentomaruReactNativeBridge', :path`).
#import <React/RCTBridgeModule.h>

// The JS facade (src/index.ts) asks for `NativeModules.Sentomaru`, the name the Android module has: remap the class to it.
@interface RCT_EXTERN_REMAP_MODULE(Sentomaru, SentomaruReactNativeModule, NSObject)

// w221-4: the single entry the JS facade calls (NativeSentomaru.ts `call(method, args)`), as the Kotlin module.
RCT_EXTERN_METHOD(call:(NSString *)method args:(NSDictionary *)args resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(initialize:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(state:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(reenrollmentReason:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(enroll:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(rotate:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(sign:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(reset:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(collectSignals:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(collectSignalsSnapshot:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(sessionId:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(renewSession:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(reattestationDue:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(reattestIfDue:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(reattest:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(sealedConfigure:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(sealedLoad:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(sealedString:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(markScreen:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(unmarkScreen:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)
RCT_EXTERN_METHOD(updateMalwareList:(NSDictionary *)options resolver:(RCTPromiseResolveBlock)resolve rejecter:(RCTPromiseRejectBlock)reject)

@end
