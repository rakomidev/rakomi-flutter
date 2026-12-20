Pod::Spec.new do |s|
  s.name             = 'rakomi_flutter'
  s.version          = '0.0.1'
  s.summary          = 'Platform keystore DPoP signing for the Rakomi Flutter SDK.'
  s.description      = 'Creates and uses the DPoP key of the Rakomi Flutter SDK in the iOS Keychain and Secure Enclave.'
  s.homepage         = 'https://rakomi.com'
  s.license          = { :file => '../LICENSE' }
  s.author           = { 'Rakomi' => 'https://rakomi.com' }
  s.source           = { :path => '.' }
  s.source_files     = 'rakomi_flutter/Sources/rakomi_flutter/**/*.swift'
  s.dependency 'Flutter'
  s.platform         = :ios, '15.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version    = '5.0'
end
