// Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires
// of any client, then tokens signed here for the edges, then the client against a
// scripted transport.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import XCTest
@testable import SignetLicense

let repoRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let vectors = JSONValue.parse(try! Data(contentsOf: repoRoot.appendingPathComponent("testdata/test-vectors.json")))!.objectValue!
let keyHex = vectors["public_key"]!.objectValue!["hex"]!.stringValue!
let kitProduct = vectors["expect"]!.objectValue!["product"]!.stringValue!
let kitInstance = vectors["expect"]!.objectValue!["instance"]!.stringValue!
let kitKey = try! LicensePublicKey(hex: keyHex)

func token(_ name: String) -> String {
    vectors["tokens"]!.arrayValue!.compactMap(\.objectValue).first { $0["name"]?.stringValue == name }!["token"]!.stringValue!
}

func kitVerify(_ t: String) -> Result<Verified, Reason> {
    verifyToken(t, publicKey: kitKey, product: kitProduct, instance: kitInstance)
}

extension Result {
    var value: Success? { try? get() }
    var reason: Failure? { if case .failure(let e) = self { return e } else { return nil } }
}

// MARK: - The kit's vectors

final class VectorTests: XCTestCase {
    func testTokenVectors() {
        for c in vectors["tokens"]!.arrayValue!.compactMap(\.objectValue) {
            let name = c["name"]!.stringValue!
            let r = kitVerify(c["token"]!.stringValue!)
            if c["valid"] == .bool(true) {
                XCTAssertNotNil(r.value, name)
            } else {
                XCTAssertEqual(r.reason?.rawValue, c["error"]?.stringValue, name)
            }
        }
        XCTAssertEqual(kitVerify(token("in-grace")).value?.inGrace, true)
        let valid = kitVerify(token("valid")).value
        XCTAssertEqual(valid?.inGrace, false)
        XCTAssertEqual(valid?.claims.entitlements, ["pro"])
        XCTAssertEqual(valid?.claims.product, kitProduct)
        XCTAssertNotNil(kitVerify(token("lifetime")).value)
        XCTAssertNil(kitVerify(token("lifetime")).value?.claims.exp)
    }

    func testValidateVectors() {
        for c in vectors["validate_responses"]!.arrayValue!.compactMap(\.objectValue) {
            let status = c["status_code"]?.numberValue.map { Int($0) } ?? 0
            let body: JSONValue? = c["body"] == .null ? nil : c["body"]
            let action = LicenseClient.decideValidate(status: status, body: body) { kitVerify($0).value != nil }
            XCTAssertEqual(action.rawValue, c["action"]?.stringValue, c["name"]?.stringValue ?? "")
        }
    }
}

// MARK: - Tokens signed here, for the edges

let signer = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 7, count: 32))
let ownKey = try! LicensePublicKey(hex: hex(signer.publicKey.rawRepresentation))

func b64(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func sign(_ header: String, _ claims: String) -> String {
    let signed = b64(Data(header.utf8)) + "." + b64(Data(claims.utf8))
    return signed + "." + b64(try! signer.signature(for: Data(signed.utf8)))
}

func claims(product: String = "p", instance: String = "m", _ extra: String = "") -> String {
    #"{"key":"K","product":""# + product + #"","instance":""# + instance +
        #"","plan":"pro","entitlements":["pro","export",7]"# + extra + "}"
}

func own(_ claims: String, product: String = "p") -> Result<Verified, Reason> {
    verifyToken(sign(#"{"alg":"EdDSA","kid":"t","typ":"JWT"}"#, claims), publicKey: ownKey, product: product, instance: "m")
}

let groupOrderL: [UInt8] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]

final class TokenTests: XCTestCase {
    func testOwnTokens() {
        let now = Int(Date().timeIntervalSince1970)
        let grace = own(claims(",\"expires_at\":\(now - 10),\"exp\":\(now + 1000),\"iat\":\(now)")).value
        XCTAssertEqual(grace?.inGrace, true)
        XCTAssertEqual(grace?.claims.expiresAt, Date(timeIntervalSince1970: TimeInterval(now - 10)))
        XCTAssertEqual(grace?.claims.issuedAt, Date(timeIntervalSince1970: TimeInterval(now)))
        XCTAssertEqual(grace?.claims.entitlements, ["pro", "export"])
        XCTAssertEqual(grace?.claims.plan, "pro")
        let lifetime = own(claims(#","expires_at":null"#)).value
        XCTAssertNotNil(lifetime)
        XCTAssertEqual(lifetime?.inGrace, false)
        XCTAssertNil(lifetime?.claims.exp)
        XCTAssertNil(lifetime?.claims.expiresAt)
        XCTAssertEqual(own(claims(",\"exp\":\(now - 1)")).reason, .expired)
        XCTAssertEqual(own(claims(",\"exp\":\(now - 1).5")).reason, .expired)
        XCTAssertNotNil(own(claims(#","exp":true"#)).value, "true is not a time")
        XCTAssertEqual(own(claims(product: "other")).reason, .product)
        XCTAssertEqual(own(claims(instance: "other")).reason, .instance)
        XCTAssertEqual(own(#"{"instance":"m"}"#, product: "").reason, .product, "a missing product claim must not equal an empty product")
        XCTAssertEqual(kitVerify(sign(#"{"alg":"EdDSA"}"#, claims())).reason, .signature, "the signature is checked before the claims")

        let good = sign(#"{"alg":"EdDSA"}"#, claims())
        let cases: [(String, Reason)] = [
            ("e30.e30", .malformed), ("a.b.c.d", .malformed), ("bm90IGpzb24.e30.AA", .malformed),
            ("bnVsbA.e30.AA", .malformed), (good + "=", .signature),
            (String(good.dropLast(10)) + "\n" + String(good.suffix(10)), .signature),
            (sign(#"{"alg":"none"}"#, claims()), .algorithm),
        ]
        for (t, want) in cases {
            XCTAssertEqual(verifyToken(t, publicKey: ownKey, product: "p", instance: "m").reason, want, t)
        }
        XCTAssertEqual(own(#"["not","an","object"]"#).reason, .malformed)
    }

    func testAlteredSignatureIsRefused() {
        let t = sign(#"{"alg":"EdDSA"}"#, claims())
        XCTAssertNotNil(verifyToken(t, publicKey: ownKey, product: "p", instance: "m").value)
        let parts = t.split(separator: ".").map(String.init)
        // S + L satisfies the same equation: malleable, so it must be refused.
        var sig = [UInt8](base64URL(parts[2])!)
        var carry = 0
        for i in 0..<32 {
            let s = Int(sig[32 + i]) + Int(groupOrderL[i]) + carry
            sig[32 + i] = UInt8(s & 0xff)
            carry = s >> 8
        }
        XCTAssertEqual(carry, 0)
        let altered = parts[0] + "." + parts[1] + "." + b64(Data(sig))
        XCTAssertEqual(verifyToken(altered, publicKey: ownKey, product: "p", instance: "m").reason, .signature)

        // The boundary itself: S = L is refused, S = L - 1 is canonical.
        XCTAssertFalse(isCanonical(Data(repeating: 0, count: 32) + Data(groupOrderL)))
        var below = groupOrderL
        below[0] -= 1
        XCTAssertTrue(isCanonical(Data(repeating: 0, count: 32) + Data(below)))
        // Above L must be refused here too: some platforms' Ed25519 refuses it as well, which
        // would hide a broken check.
        var above = groupOrderL
        above[0] += 1
        XCTAssertFalse(isCanonical(Data(repeating: 0, count: 32) + Data(above)), "S = L + 1")
        XCTAssertFalse(isCanonical(Data(repeating: 0, count: 32) + Data(repeating: 0xff, count: 32)), "the largest S")
    }

    func testPublicKeys() {
        XCTAssertThrowsError(try LicensePublicKey(hex: "abc123"))
        XCTAssertThrowsError(try LicensePublicKey(hex: String(repeating: "g", count: 64)))
        XCTAssertNoThrow(try LicensePublicKey(hex: keyHex.uppercased()))
    }
}

// MARK: - The client against a scripted transport

final class Script: @unchecked Sendable {
    typealias Call = (method: String, url: String, body: [String: JSONValue]?, licenseKey: String?)
    let routes: [String: (Int, String?)] // path -> (status, body); a nil body is a network error
    private let lock = NSLock()
    private var log: [Call] = []

    init(_ routes: [String: (Int, String?)]) { self.routes = routes }

    var calls: [Call] {
        lock.lock()
        defer { lock.unlock() }
        return log
    }

    func answer(_ r: URLRequest) throws -> (Int, Data) {
        lock.lock()
        log.append((r.httpMethod ?? "", r.url!.absoluteString, r.httpBody.flatMap { JSONValue.parse($0)?.objectValue }, r.value(forHTTPHeaderField: "X-License-Key")))
        lock.unlock()
        let path = String(r.url!.path.dropFirst("/t/acme".count))
        let (status, text) = routes[path] ?? (404, #"{"detail":"Not Found"}"#)
        guard let text else { throw URLError(.networkConnectionLost) }
        return (status, Data(text.utf8))
    }
}

func client(_ routes: [String: (Int, String?)] = [:], stored: StoredLicense? = nil, instance: Instance? = nil) -> (LicenseClient, Script) {
    let script = Script(routes)
    let c = try! LicenseClient(serverURL: "https://api.example.com/t/acme/", product: kitProduct, publicKey: keyHex,
                               instance: instance ?? (try! Instance(kind: "machine", id: kitInstance)),
                               storage: MemoryStorage(stored), transport: { try script.answer($0) })
    return (c, script)
}

func stored(_ name: String, checkedAt: Int64 = 0, triedAt: Int64 = 0) -> StoredLicense {
    StoredLicense(key: "K", token: token(name), checkedAt: checkedAt, triedAt: triedAt)
}

func refusal(_ f: () async throws -> Void) async -> LicenseError? {
    do {
        try await f()
        return nil
    } catch let e as LicenseError {
        return e
    } catch {
        return nil
    }
}

func okAnswer(_ name: String) -> String { #"{"status":"ok","token":""# + token(name) + #""}"# }

final class ClientTests: XCTestCase {
    func testActivateAndStatus() async throws {
        var (c, s) = client(["/v1/activate": (200, okAnswer("valid"))])
        let claims = try await c.activate(key: " TEST-VALID ")
        XCTAssertEqual(claims.product, kitProduct)
        let call = s.calls[0]
        XCTAssertEqual(call.method, "POST")
        XCTAssertEqual(call.url, "https://api.example.com/t/acme/v1/activate")
        XCTAssertEqual(call.body?["license_key"], .string("TEST-VALID"))
        XCTAssertEqual(call.body?["instance"], .object(["type": .string("machine"), "id": .string(kitInstance)]))
        XCTAssertNil(call.body?["email"])
        XCTAssertEqual(c.storage.get()?.key, "TEST-VALID")
        XCTAssertEqual(c.status().state, .active)
        XCTAssertTrue(c.hasEntitlement("pro"))
        XCTAssertFalse(c.hasEntitlement("agency"))

        (c, s) = client(["/v1/activate": (200, okAnswer("valid"))])
        _ = try await c.activate(key: "K", email: "buyer@example.com")
        XCTAssertEqual(s.calls[0].body?["email"], .string("buyer@example.com"))

        (c, _) = client(["/v1/activate": (409, #"{"detail":"Activation limit reached (3 of 3 seats in use)"}"#)])
        var e = await refusal { _ = try await c.activate(key: "TEST-SEATS-FULL") }
        XCTAssertEqual(e?.status, 409)
        XCTAssertTrue(e?.detail.contains("3 of 3") ?? false)
        XCTAssertNil(c.storage.get())

        (c, _) = client(["/v1/activate": (200, okAnswer("tampered-signature"))])
        e = await refusal { _ = try await c.activate(key: "TEST-VALID") }
        XCTAssertEqual(e?.status, 200)
        XCTAssertNil(c.storage.get())
        (c, _) = client(["/v1/activate": (200, nil)])
        e = await refusal { _ = try await c.activate(key: "K") }
        XCTAssertEqual(e?.status, 0)
        (c, _) = client(["/v1/activate": (500, #"{"detail":"boom"}"#)])
        e = await refusal { _ = try await c.activate(key: "K") }
        XCTAssertEqual(e?.status, 500)
        XCTAssertTrue(e?.detail.contains("having trouble") ?? false)
        (c, _) = client(["/v1/activate": (429, "slow down")])
        e = await refusal { _ = try await c.activate(key: "K") }
        XCTAssertTrue(e?.detail.contains("Wait a minute") ?? false)

        XCTAssertEqual(client(stored: stored("in-grace")).0.status().state, .grace)
        XCTAssertEqual(client(stored: stored("expired")).0.status().state, .expired)
        let wrong = client(stored: stored("wrong-instance")).0.status()
        XCTAssertEqual(wrong.state, .unlicensed)
        XCTAssertEqual(wrong.reason, .instance)
        XCTAssertNil(wrong.claims)
        XCTAssertEqual(client().0.status().state, .unlicensed)
        XCTAssertFalse(client(stored: stored("expired")).0.hasEntitlement("pro"))

        (c, s) = client(instance: try Instance.domain("shop.example.com", label: "Main store"))
        _ = await refusal { _ = try await c.activate(key: "K") }
        XCTAssertEqual(s.calls[0].body?["instance"],
                       .object(["type": .string("domain"), "id": .string("shop.example.com"), "label": .string("Main store")]))
    }

    func testRevalidate() async {
        var (c, s) = client(["/v1/validate": (200, okAnswer("lifetime"))], stored: stored("valid"))
        let replaced = await c.revalidate()
        XCTAssertEqual(replaced, .replace)
        XCTAssertEqual(c.storage.get()?.token, token("lifetime"))
        XCTAssertGreaterThan(c.storage.get()?.checkedAt ?? 0, 0)
        XCTAssertEqual(s.calls[0].body?["license_key"], .string("K"))

        let untrusted: [(Int, String?)] = [
            (503, #"{"detail":"down"}"#), (200, "<html>hotel wifi</html>"), (200, nil), (200, okAnswer("wrong-key")),
            (404, #"{"detail":"Not Found"}"#),
        ]
        for a in untrusted {
            (c, _) = client(["/v1/validate": a], stored: stored("valid"))
            let action = await c.revalidate()
            XCTAssertEqual(action, .keep, "\(a)")
            XCTAssertEqual(c.storage.get()?.token, token("valid"))
            XCTAssertEqual(c.storage.get()?.checkedAt, 0)
            XCTAssertGreaterThan(c.storage.get()?.triedAt ?? 0, 0)
        }
        for a in [(200, #"{"status":"revoked"}"#), (404, #"{"detail":"Instance not activated"}"#)] {
            (c, _) = client(["/v1/validate": (a.0, a.1)], stored: stored("valid"))
            let action = await c.revalidate()
            XCTAssertEqual(action, .drop, a.1)
            XCTAssertNil(c.storage.get())
        }

        let now = Int64(Date().timeIntervalSince1970)
        func due(_ checked: Int64, _ tried: Int64) async -> Recheck {
            await client(["/v1/validate": (503, "{}")], stored: stored("valid", checkedAt: checked, triedAt: tried)).0.revalidateIfDue()
        }
        let notDue = await due(now - 3600, 0)
        let waiting = await due(now - 6 * 86400, now - 60)
        let isDue = await due(now - 6 * 86400, now - 7 * 3600)
        XCTAssertEqual(notDue, .notDue)
        XCTAssertEqual(waiting, .notDue, "a failed try waits 6 hours")
        XCTAssertEqual(isDue, .keep)
        let none1 = await client().0.revalidateIfDue()
        let none2 = await client().0.revalidate()
        XCTAssertEqual(none1, .noLicense)
        XCTAssertEqual(none2, .noLicense)
    }

    func testDeactivate() async throws {
        for a in [(404, #"{"detail":"Instance not activated"}"#), (200, #"{"status":"ok"}"#)] {
            let (c, _) = client(["/v1/deactivate": (a.0, a.1)], stored: stored("valid"))
            try await c.deactivate()
            XCTAssertNil(c.storage.get())
        }
        let (offline, _) = client(["/v1/deactivate": (200, nil)], stored: stored("valid"))
        let e = await refusal { try await offline.deactivate() }
        XCTAssertNotNil(e)
        XCTAssertNotNil(offline.storage.get(), "a network error keeps the license")
        let (none, script) = client()
        try await none.deactivate()
        XCTAssertTrue(script.calls.isEmpty)
    }

    func testUpdates() async throws {
        func release(_ extra: String = "") -> String {
            #"{"latest":"1.10.0","changelog":null,"download_url":"/v1/download/3?lic=1&exp=9&sig=x""# + extra + "}"
        }
        var (c, s) = client(["/v1/update": (200, release())], stored: stored("valid"))
        let u = try await c.checkForUpdate(currentVersion: "1.9.2")
        XCTAssertEqual(u?.downloadURL, "https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x")
        XCTAssertEqual(u?.raw["download_url"], .string(u?.downloadURL ?? ""))
        XCTAssertEqual(u?.latest, "1.10.0")
        XCTAssertNil(u?.changelog)
        XCTAssertNil(u?.signature)
        let url = s.calls[0].url
        XCTAssertTrue(url.contains("version=1.9.2") && url.contains("channel=stable"), url)
        XCTAssertFalse(url.contains("target="))
        XCTAssertFalse(url.contains("license_key"), "the key is not in the URL")
        XCTAssertEqual(s.calls[0].licenseKey, "K", "the key travels in a header")
        let upToDate = try await c.checkForUpdate(currentVersion: "1.10.0")
        let newerBeta = try await c.checkForUpdate(currentVersion: "1.11.0-beta")
        XCTAssertNil(upToDate)
        XCTAssertNil(newerBeta)

        (c, _) = client(["/v1/update": (404, #"{"detail":"No releases"}"#)], stored: stored("valid"))
        let noReleases = try await c.checkForUpdate(currentVersion: "1.0.0")
        XCTAssertNil(noReleases)
        (c, _) = client(["/v1/update": (403, #"{"detail":"License expired"}"#)], stored: stored("valid"))
        let e = await refusal { _ = try await c.checkForUpdate(currentVersion: "1.0.0") }
        XCTAssertEqual(e?.detail, "License expired")
        (c, s) = client(["/v1/update": (200, release(#","signature":"sig-win""#))], stored: stored("valid"))
        let build = try await c.checkForUpdate(currentVersion: "1.0.0", target: "windows-x86_64")
        XCTAssertEqual(build?.signature, "sig-win")
        XCTAssertTrue(s.calls[0].url.contains("&target=windows-x86_64"))
        (c, _) = client(["/v1/update": (200, #"{"latest":"2.0.0","download_url":"HTTPS://cdn.example.com/f.zip"}"#)], stored: stored("valid"))
        let absolute = try await c.checkForUpdate(currentVersion: "1.0.0")
        XCTAssertEqual(absolute?.downloadURL, "HTTPS://cdn.example.com/f.zip")
        (c, s) = client(stored: StoredLicense(key: "A B&C=D", token: "x", checkedAt: 0, triedAt: 0))
        _ = try? await c.checkForUpdate(currentVersion: "1.0.0")
        XCTAssertEqual(s.calls[0].licenseKey, "A B&C=D", "sent as is in the header, never in the URL")
        XCTAssertEqual(c.sparkleFeedURL()?.absoluteString,
                       "https://api.example.com/t/acme/v1/update/appcast.xml?product=\(kitProduct)&license_key=A%20B%26C%3DD&channel=stable")
        let none = try await client().0.checkForUpdate(currentVersion: "1.0.0")
        XCTAssertNil(none)
        XCTAssertNil(client().0.sparkleFeedURL())
    }

    func testVersions() {
        let cases: [(String, String, Int)] = [
            ("1.10.0", "1.9.2", 1), ("1.2", "1.2.0", 0), ("v2.0.0", "2.0.0+build.7", 0), ("2.0.0-beta", "2.0.0", -1),
            ("2.0.0-alpha", "2.0.0-beta", -1), ("2.0.0-rc.2", "2.0.0-rc.10", -1), ("2.0.0", "1.99", 1), (" 1.0.1 ", "1.0.0", 1),
            ("1.0.0-1", "1.0.0-a", -1),
        ]
        for (a, b, want) in cases {
            XCTAssertEqual(LicenseClient.compareVersions(a, b), want, "\(a) vs \(b)")
        }
    }

    // MARK: Setup

    func testSetup() throws {
        let m = try Instance(kind: "machine", id: "m")
        func make(_ url: String, _ key: String = keyHex) throws {
            _ = try LicenseClient(serverURL: url, product: "p", publicKey: key, instance: m, storage: MemoryStorage())
        }
        for url in ["http://api.example.com/t/acme", "http://localhost.example.com", "http://localhost@example.com", "https://",
                    "ftp://api.example.com", "api.example.com", "file:///etc/passwd"] {
            XCTAssertThrowsError(try make(url), url)
        }
        for url in ["http://127.0.0.1:5180/t/demo/sandbox", "http://localhost:5180", "http://[::1]:5180", "HTTPS://api.example.com/t/acme"] {
            XCTAssertNoThrow(try make(url), url)
        }
        XCTAssertThrowsError(try make("https://api.example.com", "abc123"))
        XCTAssertThrowsError(try LicenseClient(serverURL: "https://a.example.com", product: "", publicKey: keyHex, instance: m, storage: MemoryStorage()))
        XCTAssertEqual(try Instance.domain("  HTTPS://www.Shop.Example.com:8443/store?x=1 ").id, "shop.example.com")
        XCTAssertEqual(try Instance(kind: "machine", id: "  abc  ").id, "abc")
        XCTAssertThrowsError(try Instance(kind: "server", id: "x"))
        XCTAssertThrowsError(try Instance(kind: "machine", id: "  "))
        XCTAssertThrowsError(try Instance.domain("https://"))
    }

    func testFiles() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("signet-swift-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let m1 = try Instance.machine(idFile: dir.appendingPathComponent("install-id"))
        XCTAssertEqual(m1.id.count, 64)
        XCTAssertTrue(m1.id.allSatisfy { "0123456789abcdef".contains($0) })
        XCTAssertEqual(try Instance.machine(idFile: dir.appendingPathComponent("install-id")), m1, "the same on the next run")

        let path = dir.appendingPathComponent("data/license.json")
        let fs = FileStorage(url: path)
        XCTAssertNil(fs.get())
        let s = StoredLicense(key: "K", token: "T", checkedAt: 1, triedAt: 2)
        try fs.set(s)
        XCTAssertEqual(fs.get(), s)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: path.deletingLastPathComponent().path), ["license.json"],
                       "no temp files left")
        let mode = try FileManager.default.attributesOfItem(atPath: path.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
        try fs.set(StoredLicense(key: "K2", token: "T", checkedAt: 1, triedAt: 2))
        XCTAssertEqual(fs.get()?.key, "K2")
        // The other SDKs' file reads the same.
        try Data(#"{"checked_at":1,"key":"K","token":"T","tried_at":2}"#.utf8).write(to: path)
        XCTAssertEqual(fs.get()?.triedAt, 2)
        for damaged in ["{not json", "null", #"{"key":"K"}"#, #"{"key":1,"token":"T"}"#] {
            try Data(damaged.utf8).write(to: path)
            XCTAssertNil(fs.get(), damaged)
        }
        try fs.clear()
        try fs.clear()
        XCTAssertNil(fs.get())
    }

    #if canImport(Security)
    func testKeychain() throws {
        let service = "signet-sdk-test-\(UUID().uuidString)"
        let ks = KeychainStorage(service: service)
        defer {
            try? ks.clear()
            try? Keychain.delete(service, "install-id")
        }
        #if targetEnvironment(simulator)
        // ponytail: the iOS simulator gives the Keychain only to tests hosted in an app, so a
        // package's tests get errSecMissingEntitlement there; a test host app would cover it.
        // A real app always has its own Keychain, and macOS runs this test in full.
        do { try Keychain.write(Data("probe".utf8), service, "probe") } catch let e as NSError where e.code == -34018 {
            throw XCTSkip("The simulator has no Keychain for tests outside an app")
        }
        try Keychain.delete(service, "probe")
        #endif
        let m1 = try Instance.machine(keychainService: service)
        XCTAssertEqual(m1.id.count, 64)
        XCTAssertEqual(try Instance.machine(keychainService: service), m1, "the same on the next run")
        XCTAssertNotEqual(try Instance.machine(keychainService: service + "-other"), m1)
        try? Keychain.delete(service + "-other", "install-id")

        XCTAssertNil(ks.get())
        let s = StoredLicense(key: "K", token: "T", checkedAt: 1, triedAt: 2)
        try ks.set(s)
        XCTAssertEqual(ks.get(), s)
        try ks.set(StoredLicense(key: "K2", token: "T", checkedAt: 3, triedAt: 4))  // replaces, no second item
        XCTAssertEqual(ks.get()?.key, "K2")
        XCTAssertEqual(try Instance.machine(keychainService: service), m1, "the license item is a separate one")
        try ks.clear()
        try ks.clear()
        XCTAssertNil(ks.get())
        XCTAssertEqual(try Instance.machine(keychainService: service), m1, "clearing the license keeps the machine")
    }
    #endif
}
