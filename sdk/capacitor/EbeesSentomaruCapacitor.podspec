# iOS side of the Sentomaru Capacitor plugin (Capacitor 7 links plugins by CocoaPods; the pod name is the one `cap sync` derives from
# package.json: @ebees/sentomaru-capacitor -> EbeesSentomaruCapacitor). The CAPPlugin subclass and its CAP_PLUGIN manifest only forward to
# SentomaruHybridCore (sdk/ios-hybrid-core) through SentomaruCapacitorBridge (ios-bridge/Sources); the SDK itself is sdk/ios.
# Those four SwiftPM targets have a CocoaPods twin each (sdk/*.podspec, same module names); the app Podfile points at them with `:path`
# (example/scripts/prepare-ios.mjs adds the lines; a plain Capacitor app does the same). No binary, no third-party pod.
Pod::Spec.new do |s|
  s.name         = 'EbeesSentomaruCapacitor'
  s.version      = '1.0.0-rc.2'
  s.summary      = 'Sentomaru SDK for Capacitor (iOS).'
  s.homepage     = 'https://github.com/e-bees-dev/sentomaru-sdk'
  s.license      = { :type => 'Proprietary', :text => 'Proprietary. Copyright e-bees.' }
  s.author       = { 'e-bees' => 'sentomaru@ebees.com.br' }
  s.source       = { :path => '.' }
  s.source_files = 'ios-bridge/Shim/*.swift', 'ios-bridge/CocoaPodsBridge/*.{h,m}'
  s.platform     = :ios, '15.0'
  s.swift_version = '6.0'
  s.dependency 'Capacitor'
  s.dependency 'SentomaruHybridCore'
  s.dependency 'SentomaruCapacitorBridge'
end
