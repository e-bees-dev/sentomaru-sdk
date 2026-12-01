# Local pod with the lab's native module (SentomaruLab: log, launch flags, lab-config.json). It lives in a pod, not in the app target, so the
# generated Xcode project stays the stock React Native one. The Podfile copies app/lab-config.json (git-ignored) into Lab/Resources before
# `pod install`, when it exists; without it the app reads Documents/lab-config.json.
Pod::Spec.new do |s|
  s.name         = 'SentomaruLab'
  s.version      = '1.0.0-rc.1'
  s.summary      = 'Sentomaru event lab: native side for React Native (iOS).'
  s.homepage     = 'https://github.com/e-bees-dev/sentomaru-sdk'
  s.license      = { :type => 'Proprietary', :text => 'Proprietary. Copyright e-bees.' }
  s.author       = { 'e-bees' => 'sentomaru@ebees.com.br' }
  s.source       = { :path => '.' }
  s.platform     = :ios, '15.0'
  s.swift_version = '6.0'
  s.source_files = 'Lab/*.{swift,m}'
  s.resources    = 'Lab/Resources/*.json'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.dependency 'React-Core'
  s.dependency 'React-RCTLinking'
end
