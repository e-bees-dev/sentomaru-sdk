# CocoaPods twin of the SwiftPM target `SentomaruReactNativeBridge` (same module name, same Swift sources) plus the React Native side that SwiftPM
# cannot build: CocoaPodsBridge/SentomaruReactNativeModuleBridge.m (RCT_EXTERN_REMAP_MODULE, needs React-Core's headers). The RN app (CocoaPods) points
# at this directory with `pod 'SentomaruReactNativeBridge', :path => '<sdk>'` (sdk/react-native/app/ios/Podfile does it).
# Source of truth stays ios-bridge/Package.swift next to the sources; this file only lists the same folders. No binary, no third-party pod.
Pod::Spec.new do |s|
  s.name         = 'SentomaruReactNativeBridge'
  s.version      = '1.0.0-rc.2'
  s.summary      = 'Sentomaru SDK for React Native (iOS).'
  s.homepage     = 'https://github.com/e-bees-dev/sentomaru-sdk'
  s.license      = { :type => 'Proprietary', :text => 'Proprietary. Copyright e-bees.' }
  s.author       = { 'e-bees' => 'sentomaru@ebees.com.br' }
  s.source       = { :path => '.' }
  s.platform     = :ios, '15.0'
  s.swift_version = '6.0'
  s.source_files = 'react-native/ios-bridge/Sources/SentomaruReactNativeBridge/**/*.swift', 'react-native/ios-bridge/CocoaPodsBridge/*.{h,m}'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.dependency 'React-Core'
  s.dependency 'SentomaruHybridCore'
end
