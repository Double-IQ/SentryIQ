import CryptoKit
import Foundation

/// Independently provisioned trust inputs required before iOS bootstrap can run.
/// Values from the bootstrap service are never used to construct this object.
public struct OwnerBootstrapRuntimeConfiguration {
    public let expectedOwnerID: String
    public let trustedSignerKeys: [RegistryAnchorSignerKey]

    public init(
        expectedOwnerID: String,
        trustedSignerKeys: [RegistryAnchorSignerKey]
    ) throws {
        guard Self.validIdentifier(expectedOwnerID, maximumLength: 256),
              !trustedSignerKeys.isEmpty else {
            throw ConfigurationError.missingIndependentTrustInputs
        }

        var seen = Set<String>()
        for key in trustedSignerKeys {
            guard Self.validIdentifier(key.keyID, maximumLength: 128),
                  seen.insert(key.keyID).inserted,
                  key.role == "registry-anchor",
                  key.algorithm == "ES256",
                  Self.isP256SubjectPublicKeyInfo(key.subjectPublicKeyInfoDER) else {
                throw ConfigurationError.invalidRegistrySignerPin
            }
        }

        self.expectedOwnerID = expectedOwnerID
        self.trustedSignerKeys = trustedSignerKeys.map {
            RegistryAnchorSignerKey(
                keyID: $0.keyID,
                role: $0.role,
                algorithm: $0.algorithm,
                subjectPublicKeyInfoDER: Data($0.subjectPublicKeyInfoDER)
            )
        }
    }

    public func makeTrustStateStore(
        service: String = "co.bichet.sentryiq.master-companion"
    ) -> ProtectedTrustStateStore {
        ProtectedTrustStateStore(
            service: service,
            expectedOwnerID: expectedOwnerID,
            trustedSignerKeys: trustedSignerKeys
        )
    }

    public enum ConfigurationError: Error {
        case missingIndependentTrustInputs
        case invalidRegistrySignerPin
    }

    private static func validIdentifier(_ value: String, maximumLength: Int) -> Bool {
        guard !value.isEmpty, value.utf8.count <= maximumLength else { return false }
        return value.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
            ($0 >= 97 && $0 <= 122) || $0 == 46 || $0 == 95 || $0 == 58 || $0 == 45
        }
    }

    private static func isP256SubjectPublicKeyInfo(_ encoded: Data) -> Bool {
        let prefix = Data(hex: "3059301306072a8648ce3d020106082a8648ce3d03010703420004")!
        guard encoded.count == prefix.count + 64,
              encoded.starts(with: prefix) else { return false }
        return (try? P256.Signing.PublicKey(
            rawRepresentation: Data(encoded.suffix(64))
        )) != nil
    }
}

/// The consuming application owns this provider. Returning nil means no
/// independently provisioned trust configuration is available; callers must stop.
public protocol OwnerBootstrapRuntimeConfigurationProvider {
    func load() throws -> OwnerBootstrapRuntimeConfiguration?
}

private extension Data {
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
