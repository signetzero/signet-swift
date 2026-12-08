// The SDK against a running server (scripts/sdk_e2e_server.py), through its default
// transport: the sandbox test keys, then a live license through update, download, the
// Sparkle feed and revocation. Skipped unless SIGNET_E2E names that server's data folder.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import SignetLicense

final class EndToEndTests: XCTestCase {
    let base = "http://127.0.0.1:5191/t/demo"

    func fetch(_ url: String, method: String = "GET", bearer: String? = nil) async throws -> (Int, Data) {
        var r = URLRequest(url: URL(string: url)!)
        r.httpMethod = method
        if let bearer { r.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization") }
        return try await defaultTransport(r)
    }

    func refused(_ status: Int, _ words: String, _ f: () async throws -> Void) async -> Bool {
        guard let e = await refusal(f) else { return false }
        return e.status == status && (words.isEmpty || e.detail.contains(words))
    }

    func testAgainstARunningServer() async throws {
        guard let dir = ProcessInfo.processInfo.environment["SIGNET_E2E"] else {
            throw XCTSkip("Set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py")
        }
        let folder = URL(fileURLWithPath: dir)
        let ids = JSONValue.parse(try Data(contentsOf: folder.appendingPathComponent("ids.json")))!.objectValue!
        let keys = JSONValue.parse(try await fetch(base + "/kit/keys.json").1)!.objectValue!
        let sandboxKey = keys["sandbox"]!.objectValue!["hex"]!.stringValue!
        let liveKey = keys["live"]!.objectValue!["hex"]!.stringValue!
        let machine = try Instance.machine(idFile: folder.appendingPathComponent("client/install-id"), label: "Test laptop")
        let sandbox = base + "/sandbox"
        func client(_ url: String, _ key: String, _ instance: Instance, _ storage: any LicenseStorage) throws -> LicenseClient {
            try LicenseClient(serverURL: url, product: "cli-tool", publicKey: key, instance: instance, storage: storage)
        }
        func mem(_ key: String) -> MemoryStorage { MemoryStorage(StoredLicense(key: key, token: "x", checkedAt: 0, triedAt: 0)) }

        // sandbox
        let sb = try client(sandbox, sandboxKey, machine, MemoryStorage())
        let claims = try await sb.activate(key: "TEST-VALID")
        XCTAssertEqual(claims.plan, "pro")
        XCTAssertEqual(claims.entitlements.sorted(), ["export", "pro"], "the real product's entitlements")
        XCTAssertEqual(claims.instance, machine.id)
        XCTAssertEqual(sb.status().state, .active)
        XCTAssertTrue(sb.hasEntitlement("export"))
        let replaced = await sb.revalidate()
        XCTAssertEqual(replaced, .replace)
        let sandboxToken = sb.storage.get()!.token
        try await sb.deactivate()
        XCTAssertEqual(sb.status().state, .unlicensed)
        let lifetime = try await sb.activate(key: "TEST-LIFETIME")
        XCTAssertNil(lifetime.exp)
        var ok = await refused(409, "3 of 3") { _ = try await sb.activate(key: "TEST-SEATS-FULL") }
        XCTAssertTrue(ok, "TEST-SEATS-FULL is refused with the server's sentence")
        ok = await refused(403, "expired") { _ = try await sb.activate(key: "TEST-EXPIRED") }
        XCTAssertTrue(ok, "TEST-EXPIRED")
        ok = await refused(503, "having trouble") { _ = try await sb.activate(key: "TEST-SERVER-DOWN") }
        XCTAssertTrue(ok, "TEST-SERVER-DOWN")
        ok = await refused(404, "Unknown license key") { _ = try await sb.activate(key: "NOPE") }
        XCTAssertTrue(ok, "an unknown key")
        let revoked = try client(sandbox, sandboxKey, machine, mem("TEST-REVOKED"))
        let dropped = await revoked.revalidate()
        XCTAssertEqual(dropped, .drop)
        XCTAssertEqual(revoked.status().state, .unlicensed)
        let down = try client(sandbox, sandboxKey, machine, mem("TEST-SERVER-DOWN"))
        let kept = await down.revalidate()
        XCTAssertEqual(kept, .keep)
        XCTAssertEqual(down.storage.get()?.key, "TEST-SERVER-DOWN")
        XCTAssertNotEqual(sandboxKey, liveKey)

        // live
        let file = FileStorage(url: folder.appendingPathComponent("client/license.json"))
        let live = try client(base, liveKey, machine, file)
        let liveClaims = try await live.activate(key: "DEMO-SDK-0001")
        XCTAssertEqual(liveClaims.plan, "pro")
        XCTAssertEqual(live.status().state, .active)
        let swapped = try client(base, liveKey, machine, MemoryStorage(StoredLicense(key: "K", token: sandboxToken, checkedAt: 0, triedAt: 0)))
        XCTAssertEqual(swapped.status().reason, .signature, "a sandbox token never unlocks live")
        XCTAssertEqual(JSONValue.parse(try Data(contentsOf: file.url))?.objectValue?["key"], .string("DEMO-SDK-0001"))
        let again = await live.revalidate()
        XCTAssertEqual(again, .replace)
        let notDue = await live.revalidateIfDue()
        XCTAssertEqual(notDue, .notDue)

        let u = try await live.checkForUpdate(currentVersion: "1.0.0")
        XCTAssertEqual(u?.latest, "1.2.0")
        XCTAssertTrue(u?.downloadURL.hasPrefix(base + "/v1/download/") ?? false)
        let zip = try await fetch(u!.downloadURL)
        XCTAssertEqual(String(decoding: zip.1, as: UTF8.self), "zip bytes 1.2.0")
        let w = try await live.checkForUpdate(currentVersion: "1.0.0", target: "windows-x86_64")
        XCTAssertEqual(w?.signature, "sig-abc")
        let msi = try await fetch(w!.downloadURL)
        XCTAssertEqual(String(decoding: msi.1, as: UTF8.self), "msi bytes 1.2.0")
        let upToDate = try await live.checkForUpdate(currentVersion: "1.2.0")
        XCTAssertNil(upToDate)

        // Sparkle: the feed offers the macos build with its edSignature, and the link downloads.
        let feed = try await fetch(live.sparkleFeedURL()!.absoluteString)
        let xml = String(decoding: feed.1, as: UTF8.self)
        XCTAssertEqual(feed.0, 200)
        XCTAssertTrue(xml.contains(#"sparkle:edSignature="ed-sig-mac""#), xml)
        let link = xml.components(separatedBy: #"url=""#)[1].components(separatedBy: "\"")[0].replacingOccurrences(of: "&amp;", with: "&")
        let dmg = try await fetch(link)
        XCTAssertEqual(String(decoding: dmg.1, as: UTF8.self), "dmg bytes 1.2.0")

        // The default transport answers a redirect as it is, never following it.
        let redirect = try await fetch(base + "/kit/keys.json/")
        XCTAssertEqual(redirect.0, 307)

        let other = try client(base, liveKey, try Instance(kind: "machine", id: String(repeating: "a", count: 64)), MemoryStorage())
        let third = try client(base, liveKey, try Instance(kind: "machine", id: String(repeating: "b", count: 64)), MemoryStorage())
        _ = try await other.activate(key: "DEMO-SDK-0001")
        ok = await refused(409, "") { _ = try await third.activate(key: "DEMO-SDK-0001") }
        XCTAssertTrue(ok, "the plan's 2 seats are enforced")
        try await other.deactivate()
        let freed = try await third.activate(key: "DEMO-SDK-0001")
        XCTAssertEqual(freed.plan, "pro", "freeing a seat lets another machine in")

        let licenseID = Int(ids["license_id"]!.numberValue!)
        let revoke = try await fetch("http://127.0.0.1:5191/admin/api/licenses/\(licenseID)/revoke", method: "POST",
                                     bearer: ids["console_token"]!.stringValue!)
        XCTAssertEqual(revoke.0, 200, "revoked in the console")
        let gone = await live.revalidate()
        XCTAssertEqual(gone, .drop)
        XCTAssertEqual(live.status().state, .unlicensed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.url.path), "the file is gone")
        ok = await refused(403, "revoked") { _ = try await live.activate(key: "DEMO-SDK-0001") }
        XCTAssertTrue(ok, "activating it again is refused")

        // One HTTPS call through the default transport: any status (not "couldn't reach") means TLS works.
        let tls = try LicenseClient(serverURL: "https://example.com", product: "p",
                                    publicKey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                                    instance: try Instance(kind: "machine", id: "m"), storage: MemoryStorage())
        let tlsError = await refusal { _ = try await tls.activate(key: "K") }
        XCTAssertGreaterThan(tlsError?.status ?? 0, 0, "HTTPS through the default transport")
    }
}
