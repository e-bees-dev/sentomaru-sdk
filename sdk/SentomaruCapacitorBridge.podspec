# CocoaPods twin of the SwiftPM target `SentomaruCapacitorBridge` (same module name, same sources), so the Capacitor 7 app (CocoaPods) can link it:
# the app Podfile points at this directory with `pod 'SentomaruCapacitorBridge', :path => '<sdk>'` (sdk/capacitor/example/scripts/prepare-ios.mjs does it).
# Source of truth stays the Package.swift next to the sources; this file only lists the same folder. No binary, no third-party pod.
Pod::Spec.new do |s|
  s.name         = 'SentomaruCapacitorBridge'
  s.version      = '1.0.0-rc.2'
  s.summary      = 'Sentomaru iOS: SentomaruCapacitorBridge.'
  s.homepage     = 'https://github.com/e-bees-dev/sentomaru-sdk'
  s.license      = { :type => 'Proprietary', :text => 'Proprietary. Copyright e-bees.' }
  s.author       = { 'e-bees' => 'sentomaru@ebees.com.br' }
  s.source       = { :path => '.' }
  s.platform     = :ios, '15.0'
  s.swift_version = '6.0'
  s.source_files = 'capacitor/ios-bridge/Sources/SentomaruCapacitorBridge/**/*.swift'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.dependency 'SentomaruHybridCore'
end
