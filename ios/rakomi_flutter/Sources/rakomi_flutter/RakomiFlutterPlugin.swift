import Flutter
import Foundation

/// Answers the `rakomi_flutter/dpop` channel: creates, uses and deletes the
/// DPoP key in the Keychain. Keychain work runs on one serial queue, so calls
/// for the same alias never race; results go back on the main thread.
public final class RakomiFlutterPlugin: NSObject, FlutterPlugin {
    private let queue = DispatchQueue(label: "com.rakomi.flutter.dpop")

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "rakomi_flutter/dpop", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(RakomiFlutterPlugin(), channel: channel)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let arguments = call.arguments as? [String: Any]
        guard let alias = arguments?["alias"] as? String, DpopKeychain.isDpopAlias(alias) else {
            result(FlutterError(code: "invalid_alias", message: "not a DPoP key alias", details: nil))
            return
        }
        let work: () throws -> Any?
        switch call.method {
        case "generateSessionKey":
            work = {
                let point = try DpopKeychain.publicCoordinates(alias: alias)
                return ["x": Self.base64UrlNoPad(point.x), "y": Self.base64UrlNoPad(point.y)]
            }
        case "sign":
            guard let input = arguments?["signingInput"] as? FlutterStandardTypedData else {
                result(FlutterError(code: "invalid_argument", message: "signingInput is required", details: nil))
                return
            }
            work = { FlutterStandardTypedData(bytes: try DpopKeychain.sign(alias: alias, input: input.data)) }
        case "keyBacking":
            work = { try DpopKeychain.backing(alias: alias) }
        case "destroySessionKey":
            work = {
                try DpopKeychain.destroy(alias: alias)
                return nil
            }
        default:
            result(FlutterMethodNotImplemented)
            return
        }
        queue.async {
            let reply: Any?
            do {
                reply = try work()
            } catch {
                reply = FlutterError(code: "keystore_error", message: DpopKeychain.Failure.kind(of: error), details: nil)
            }
            DispatchQueue.main.async { result(reply) }
        }
    }

    private static func base64UrlNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
