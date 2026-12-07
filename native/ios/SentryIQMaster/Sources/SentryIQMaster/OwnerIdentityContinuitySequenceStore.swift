import Foundation
import Security

/// Keychain-backed monotonic sequence for signed owner-continuity envelopes.
///
/// This prevents replay across ordinary app restarts. It is not a server-side
/// anti-rollback anchor; Keychain loss/reset must trigger a fail-closed re-sync.
public final class OwnerIdentityContinuitySequenceStore {
    public enum StoreError: Error {
        case invalidOwner
        case keychain(OSStatus)
        case rollbackOrReplay
        case readbackMismatch
    }

    private let ownerID: String
    private let service = "co.bichet.sentryiq.owner-continuity-sequence.v1"
    private let lock = NSLock()

    public init(ownerID: String) throws {
        guard !ownerID.isEmpty, ownerID.utf8.count <= 256 else { throw StoreError.invalidOwner }
        self.ownerID = ownerID
    }

    /// Returns zero only when no sequence item has ever been stored for this owner.
    public func load() throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return 0 }
        guard status == errSecSuccess, let data = result as? Data, data.count == 8 else {
            throw StoreError.keychain(status == errSecSuccess ? errSecDecode : status)
        }
        let value = data.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard value > 0 else { throw StoreError.keychain(errSecDecode) }
        return value
    }

    /// Persists a strictly increasing positive sequence and verifies readback.
    public func save(_ sequence: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard sequence > 0 else { throw StoreError.rollbackOrReplay }
        let current = try loadUnlocked()
        guard sequence > current else { throw StoreError.rollbackOrReplay }
        var value = sequence.bigEndian
        let data = withUnsafeBytes(of: &value) { Data($0) }
        let query = baseQuery()
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw StoreError.keychain(addStatus) }
        } else if status != errSecSuccess {
            throw StoreError.keychain(status)
        }
        guard try loadUnlocked() == sequence else { throw StoreError.readbackMismatch }
    }

    private func loadUnlocked() throws -> UInt64 {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return 0 }
        guard status == errSecSuccess, let data = result as? Data, data.count == 8 else {
            throw StoreError.keychain(status == errSecSuccess ? errSecDecode : status)
        }
        let value = data.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard value > 0 else { throw StoreError.keychain(errSecDecode) }
        return value
    }

    private func baseQuery() -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: ownerID]
    }
}
