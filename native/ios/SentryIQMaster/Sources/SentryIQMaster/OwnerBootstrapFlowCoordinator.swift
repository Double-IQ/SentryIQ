#if canImport(UIKit)
import Foundation
import UIKit

/// Library-level composition for a consuming iOS application.
///
/// The app supplies the authenticated HTTP client and an explicit root-selection
/// UI. This coordinator loads existing Secure Enclave identity only; it never
/// creates or repairs a missing master keyset.
@MainActor
public final class OwnerBootstrapFlowCoordinator {
    public typealias RootSelection = (
        _ eligibleRootKeyIDs: [String],
        _ completion: @escaping (String?) -> Void
    ) -> Void

    private let client: OwnerBootstrapHTTPClient
    private let configurationProvider: OwnerBootstrapRuntimeConfigurationProvider
    private let keyStore: SecureEnclaveMasterKeyStore
    private let presenter: OwnerFingerprintApprovalPresenter

    public init(
        client: OwnerBootstrapHTTPClient,
        configurationProvider: OwnerBootstrapRuntimeConfigurationProvider,
        keyStore: SecureEnclaveMasterKeyStore = SecureEnclaveMasterKeyStore()
    ) {
        self.client = client
        self.configurationProvider = configurationProvider
        self.keyStore = keyStore
        self.presenter = OwnerFingerprintApprovalPresenter(keyStore: keyStore)
    }

    public func start(
        from viewController: UIViewController,
        selectRoot: @escaping RootSelection,
        onSessionExpired: (() -> Void)? = nil,
        completion: @escaping (Result<OwnerBootstrapHTTPClient.VerifiedBootstrapState, Error>) -> Void
    ) {
        let configuration: OwnerBootstrapRuntimeConfiguration
        do {
            guard let loaded = try configurationProvider.load() else {
                throw FlowError.bootstrapNotProvisioned
            }
            configuration = loaded
        } catch {
            completion(.failure(error))
            return
        }

        let trustStore = configuration.makeTrustStateStore()
        let keyset: MasterPublicKeySet
        do {
            // Read-only identity load. No implicit key creation on first run or restore.
            keyset = try keyStore.loadExisting()
        } catch {
            completion(.failure(error))
            return
        }
        guard let localDigest = keyset.deviceKeysetDigest,
              localDigest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            completion(.failure(FlowError.invalidLocalMasterKeyset))
            return
        }

        let orchestrator = OwnerBootstrapOrchestrator(client: client, trustStore: trustStore)
        orchestrator.begin { [weak self, weak viewController] result in
            DispatchQueue.main.async {
                guard let self, let viewController else {
                    completion(.failure(CancellationError()))
                    return
                }
                switch result {
                case .failure(let error):
                    Self.notifySessionExpiry(for: error, callback: onSessionExpired)
                    completion(.failure(error))
                case .success(.alreadyTrusted(let verified)):
                    do {
                        let acceptedKeysetDigest = try OwnerBootstrapApprovalContext.masterKeysetDigest(
                            fromCanonicalBundle: verified.trustState.bundle
                        )
                        guard acceptedKeysetDigest == localDigest else {
                            completion(.failure(FlowError.candidateMasterKeysetMismatch))
                            return
                        }
                        completion(.success(verified))
                    } catch {
                        completion(.failure(error))
                    }
                case .success(.awaitingOwnerApproval(let prepared, let challenge)):
                    let rootIDs: [String]
                    do {
                        rootIDs = try OwnerBootstrapApprovalContext.availableReleaseRootKeyIDs(in: prepared)
                    } catch {
                        completion(.failure(error))
                        return
                    }
                    selectRoot(rootIDs) { [weak self, weak viewController] selectedRootID in
                        guard let self, let viewController else {
                            completion(.failure(CancellationError()))
                            return
                        }
                        guard let selectedRootID else {
                            completion(.failure(CancellationError()))
                            return
                        }
                        let context: OwnerBootstrapApprovalContext
                        do {
                            context = try OwnerBootstrapApprovalContext.fromVerifiedCandidate(
                                prepared,
                                rootKeyID: selectedRootID
                            )
                        } catch {
                            completion(.failure(error))
                            return
                        }
                        guard context.deviceKeysetDigest == localDigest else {
                            completion(.failure(FlowError.candidateMasterKeysetMismatch))
                            return
                        }
                        self.presenter.present(
                            from: viewController,
                            details: context.rootDetails,
                            canonicalBundle: context.canonicalBundle,
                            ownerIdentifier: context.ownerIdentifier,
                            rootRole: context.rootDetails.role,
                            rootKeyID: selectedRootID,
                            deviceKeysetDigest: context.deviceKeysetDigest,
                            purpose: challenge.purpose,
                            challenge: challenge.bytes,
                            expiresAt: challenge.expiresAt,
                            verifiedState: prepared
                        ) { proofResult in
                            switch proofResult {
                            case .failure(let error):
                                Self.notifySessionExpiry(for: error, callback: onSessionExpired)
                                completion(.failure(error))
                            case .success(let proof):
                                orchestrator.complete(
                                    prepared: prepared,
                                    challenge: challenge,
                                    proof: proof
                                ) { finalResult in
                                    DispatchQueue.main.async {
                                        if case .failure(let error) = finalResult {
                                            Self.notifySessionExpiry(for: error, callback: onSessionExpired)
                                        }
                                        completion(finalResult)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private static func notifySessionExpiry(
        for error: Error,
        callback: (() -> Void)?
    ) {
        guard let callback,
              let clientError = error as? OwnerBootstrapHTTPClient.ClientError else { return }
        switch clientError {
        case .httpStatus(401):
            callback()
        case .httpStatusResponse(401, _):
            callback()
        case .httpStatusResponse(403, let body)
            where body.contains("Authentication required.")
                && !body.contains("Fresh authentication required."):
            callback()
        default:
            break
        }
    }

    public enum FlowError: Error {
        case bootstrapNotProvisioned
        case invalidLocalMasterKeyset
        case candidateMasterKeysetMismatch
    }
}
#endif
