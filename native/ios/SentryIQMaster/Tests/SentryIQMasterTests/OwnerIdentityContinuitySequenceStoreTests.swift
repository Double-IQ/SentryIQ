import XCTest
@testable import SentryIQMaster

final class OwnerIdentityContinuitySequenceStoreTests: XCTestCase {
    private let owner = "sequence-store-test-owner"

    func testSequenceIsOwnerScopedAndMonotonic() throws {
        let store = try OwnerIdentityContinuitySequenceStore(ownerID: owner)
        XCTAssertEqual(try store.load(), 0)
        try store.save(1)
        XCTAssertEqual(try store.load(), 1)
        try store.save(4)
        XCTAssertEqual(try store.load(), 4)
        XCTAssertThrowsError(try store.save(4))
        XCTAssertThrowsError(try store.save(3))
        let other = try OwnerIdentityContinuitySequenceStore(ownerID: owner + "-other")
        XCTAssertEqual(try other.load(), 0)
    }

    func testInvalidOwnerRejected() {
        XCTAssertThrowsError(try OwnerIdentityContinuitySequenceStore(ownerID: ""))
        XCTAssertThrowsError(try OwnerIdentityContinuitySequenceStore(ownerID: String(repeating: "x", count: 257)))
    }
}
