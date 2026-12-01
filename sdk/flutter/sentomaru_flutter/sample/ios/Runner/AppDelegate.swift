import Flutter
import UIKit
import os.log

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    registerLabChannel(messenger: engineBridge.applicationRegistrar.messenger())
  }

  // Laboratorio de eventos (lib/lab_main.dart): log com a tag no os_log e disparo sem toque pelos argumentos de lancamento.
  private func registerLabChannel(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(name: "br.com.ebees.sentomaru.lab/native", binaryMessenger: messenger)
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "log":
        let args = call.arguments as? [String: Any]
        let tag = args?["tag"] as? String ?? "SentomaruLab"
        let line = args?["line"] as? String ?? ""
        // So nome e resultado: o lado Dart ja tirou qualquer valor secreto.
        os_log("%{public}@ %{public}@", log: OSLog(subsystem: "br.com.ebees.sentomaru.lab.flutter", category: tag), type: .default, tag, line)
        result(nil)
      case "launchFlags":
        // `xcrun devicectl device process launch ... br.com.ebees.sentomaru.lab.flutter -- -labauto` (ou -labpolicy).
        let args = ProcessInfo.processInfo.arguments
        let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first ?? ""
        result([
          "auto": args.contains("-labauto") || args.contains("labauto"),
          "policy": args.contains("-labpolicy") || args.contains("labpolicy"),
          "reset": args.contains("-labreset") || args.contains("labreset"),
          "filesDir": docs,
        ])
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}
