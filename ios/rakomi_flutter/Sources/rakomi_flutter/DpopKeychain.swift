import CryptoKit
import Foundation
import Security

/// The DPoP key in the Keychain: P-256, signing only, not extractable, kept
/// under its alias until `destroy`. Created in the Secure Enclave when the
/// device has one; otherwise (the iOS Simulator) a Keychain key. Either way it
/// is readable only on this device after its first unlock, and never in a
/// backup. Keychain items outlive an uninstall of the app. `backing` reads
/// where the key actually is.
///
/// A failure names only its kind, never the Keychain's error text.
enum DpopKeychain {
    static let aliasPrefix = "com.rakomi.dpop."
    private static let creation = NSLock()

    enum Failure: Error {
        case noKey
        case keychain(OSStatus)
        case crypto(String)

        /// What the caller sees: the case, the Keychain status number, or this
        /// file's own fixed reason; never text the Keychain produced.
        var kind: String {
            switch self {
            case .noKey: return "noKey"
            case .keychain(let status): return "keychain(\(status))"
            case .crypto(let reason): return "crypto(\(reason))"
            }
        }

        /// The kind of any error thrown while using the key: a `Failure` names
        /// its case, anything else its type.
        static func kind(of error: Error) -> String {
            (error as? Failure)?.kind ?? String(describing: type(of: error))
        }
    }

    static func isDpopAlias(_ alias: String) -> Bool {
        alias.count > aliasPrefix.count && alias.hasPrefix(aliasPrefix)
    }

    /// The public point of the key under `alias`, created when there is none.
    /// Creation is serialized across the whole process, so two callers (two
    /// engines, two modules) never create two keys under one alias.
    static func publicCoordinates(alias: String) throws -> (x: Data, y: Data) {
        creation.lock()
        let created = Result { try existingKey(alias: alias) ?? generate(alias: alias) }
        creation.unlock()
        let key = try created.get()
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw Failure.crypto("no public key") }
        var error: Unmanaged<CFError>?
        guard let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw Failure.crypto("export failed")
        }
        // X9.63 uncompressed point: 0x04 ‖ X ‖ Y.
        guard point.count == 65, point.first == 0x04 else { throw Failure.crypto("unexpected public key form") }
        return (point.subdata(in: 1..<33), point.subdata(in: 33..<65))
    }

    /// An ES256 signature over `input` as raw `R‖S`; fails when there is no key.
    static func sign(alias: String, input: Data) throws -> Data {
        guard let key = try existingKey(alias: alias) else { throw Failure.noKey }
        var error: Unmanaged<CFError>?
        guard
            let der = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, input as CFData, &error) as Data?
        else {
            throw Failure.crypto("sign failed")
        }
        do {
            return try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        } catch {
            throw Failure.crypto("unexpected signature form")
        }
    }

    /// Where the key under `alias` is kept, read from the key itself:
    /// `secureEnclave` or `keychain`; nil when there is no key.
    static func backing(alias: String) throws -> String? {
        guard let key = try existingKey(alias: alias) else { return nil }
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        let token = attributes?[kSecAttrTokenID as String] as? String
        return token == (kSecAttrTokenIDSecureEnclave as String) ? "secureEnclave" : "keychain"
    }

    static func destroy(alias: String) throws {
        let status = SecItemDelete(query(alias: alias) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.keychain(status) }
    }

    private static func query(alias: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag as String: Data(alias.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        ]
    }

    private static func existingKey(alias: String) throws -> SecKey? {
        var lookup = query(alias: alias)
        lookup[kSecReturnRef as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            // swift-format-ignore: NeverForceUnwrap
            return (item as! SecKey)
        case errSecItemNotFound:
            return nil
        default:
            throw Failure.keychain(status)
        }
    }

    private static func generate(alias: String) throws -> SecKey {
        let secureEnclave = SecureEnclave.isAvailable
        var flags: SecAccessControlCreateFlags = []
        if secureEnclave { flags.insert(.privateKeyUsage) }
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &error)
        else {
            throw Failure.crypto("access control failed")
        }
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrIsExtractable as String: false,
                kSecAttrApplicationTag as String: Data(alias.utf8),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        if secureEnclave {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw Failure.crypto("key creation failed")
        }
        return key
    }
}
