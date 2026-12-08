// Licensing for Swift apps: Mac apps (with a Sparkle feed), iOS apps, command-line tools
// and servers. Activate a key, check it offline whenever you like, re-check it in the
// background, free the seat, and find updates. Implements the client spec
// (<server>/kit/spec.md) exactly; the tests run every kit test vector.
//
// Tokens are verified with CryptoKit (swift-crypto on Linux). No other dependencies.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
#if canImport(Security)
import Security
#endif

// MARK: - Errors

/// A refusal from the license server. `detail` is a sentence written for the user: show it
/// as is. `status` is the HTTP status, or 0 when the server couldn't be reached (or the
/// license file couldn't be written).
public struct LicenseError: Error, Equatable, LocalizedError, CustomStringConvertible {
    public let status: Int
    public let detail: String
    public var errorDescription: String? { detail }
    public var description: String { detail }
}

/// A mistake in how the client is set up (the server URL, the public key, the instance):
/// fix the code.
public struct SetupError: Error, Equatable, CustomStringConvertible {
    public let message: String
    public var description: String { message }
}

// MARK: - JSON

/// JSON as read from a token or an answer. Strict about types: `true` is never a number.
public enum JSONValue: Sendable, Equatable, Decodable {
    case null, bool(Bool), number(Double), string(String), array([JSONValue]), object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public var stringValue: String? { if case .string(let s) = self { return s } else { return nil } }
    public var numberValue: Double? { if case .number(let n) = self { return n } else { return nil } }
    public var arrayValue: [JSONValue]? { if case .array(let a) = self { return a } else { return nil } }
    public var objectValue: [String: JSONValue]? { if case .object(let o) = self { return o } else { return nil } }

    static func parse(_ data: Data) -> JSONValue? { try? JSONDecoder().decode(JSONValue.self, from: data) }
}

// MARK: - Tokens

/// The step that rejected a token, as the spec names them.
public enum Reason: String, Error, Sendable {
    case malformed, algorithm, signature, expired, product, instance
}

/// What a verified token says.
public struct Claims: Sendable, Equatable {
    public let key: String
    public let product: String
    public let instance: String
    /// The plan's name, for display.
    public let plan: String
    /// The features this license unlocks: gate features on these.
    public let entitlements: [String]
    /// When the license expires, for display; nil = lifetime.
    public let expiresAt: Date?
    /// When it stops working: `expiresAt` plus the grace period; nil = never.
    public let exp: Date?
    public let issuedAt: Date?
    /// Every claim as signed, including any not listed above.
    public let raw: [String: JSONValue]

    init(_ raw: [String: JSONValue]) {
        func text(_ k: String) -> String { raw[k]?.stringValue ?? "" }
        func at(_ k: String) -> Date? { raw[k]?.numberValue.map { Date(timeIntervalSince1970: $0) } }
        key = text("key")
        product = text("product")
        instance = text("instance")
        plan = text("plan")
        entitlements = raw["entitlements"]?.arrayValue?.compactMap { $0.stringValue } ?? []
        expiresAt = at("expires_at")
        exp = at("exp")
        issuedAt = at("iat")
        self.raw = raw
    }
}

/// A token that passed every check. `inGrace`: past `expiresAt` but before `exp`, so the
/// license still works; show a renewal notice.
public struct Verified: Sendable, Equatable {
    public let claims: Claims
    public let inGrace: Bool
}

/// The license public key: raw Ed25519, written as the console's 64 hex characters.
public struct LicensePublicKey: @unchecked Sendable {
    let key: Curve25519.Signing.PublicKey

    public init(hex: String) throws {
        guard hex.utf8.count == 64, let raw = Self.bytes(hex) else {
            throw SetupError(message: "The public key is 64 hex characters (raw Ed25519)")
        }
        do { key = try Curve25519.Signing.PublicKey(rawRepresentation: raw) } catch {
            throw SetupError(message: "The public key is not a valid Ed25519 key")
        }
    }

    static func bytes(_ hex: String) -> Data? {
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48
            case 97...102: return c - 87
            case 65...70: return c - 55
            default: return nil
            }
        }
        var out = Data()
        var it = hex.utf8.makeIterator()
        while let a = it.next() {
            guard let b = it.next(), let hi = nibble(a), let lo = nibble(b) else { return nil }
            out.append(hi << 4 | lo)
        }
        return out
    }
}

// The group order L, little endian: S must be below it.
private let groupOrder: [UInt8] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]

/// S + L satisfies the same equation as S: refuse it here, whatever the platform's
/// Ed25519 does, so a signature can't be altered and still pass.
func isCanonical(_ sig: Data) -> Bool {
    let s = [UInt8](sig.suffix(32))
    for i in stride(from: 31, through: 0, by: -1) where s[i] != groupOrder[i] {
        return s[i] < groupOrder[i]
    }
    return false // S == L
}

/// base64url without padding, as JWS uses it.
func base64URL(_ s: String) -> Data? {
    guard s.utf8.count % 4 != 1 else { return nil }
    var out = Data()
    var acc: UInt32 = 0
    var bits: UInt32 = 0
    for c in s.utf8 {
        let v: UInt32
        switch c {
        case 65...90: v = UInt32(c) - 65
        case 97...122: v = UInt32(c) - 71
        case 48...57: v = UInt32(c) + 4
        case 45: v = 62
        case 95: v = 63
        default: return nil
        }
        acc = acc << 6 | v
        bits += 6
        if bits >= 8 {
            bits -= 8
            out.append(UInt8(truncatingIfNeeded: acc >> bits))
            acc &= (1 << bits) - 1
        }
    }
    return out
}

private func jsonPart(_ part: String) -> [String: JSONValue]? {
    base64URL(part).flatMap(JSONValue.parse)?.objectValue
}

/// Checks a license token in the order the spec gives.
public func verifyToken(_ token: String, publicKey: LicensePublicKey, product: String, instance: String) -> Result<Verified, Reason> {
    // 1. Three parts, or reject.
    let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 3 else { return .failure(.malformed) }

    // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
    guard let header = jsonPart(parts[0]) else { return .failure(.malformed) }
    guard header["alg"]?.stringValue == "EdDSA" else { return .failure(.algorithm) }

    // 3. The signature over the bytes as received, never re-encoded JSON.
    guard let sig = base64URL(parts[2]), sig.count == 64, isCanonical(sig),
          publicKey.key.isValidSignature(sig, for: Data((parts[0] + "." + parts[1]).utf8)) else {
        return .failure(.signature)
    }
    guard let claims = jsonPart(parts[1]) else { return .failure(.malformed) }

    // 4. exp absent = lifetime; exp passed = the license is over.
    let now = Date().timeIntervalSince1970
    if let exp = claims["exp"]?.numberValue, now >= exp { return .failure(.expired) }

    // 5. Signed for this product and this site or machine.
    guard claims["product"]?.stringValue == product else { return .failure(.product) }
    guard claims["instance"]?.stringValue == instance else { return .failure(.instance) }

    let inGrace = claims["expires_at"]?.numberValue.map { now > $0 } ?? false
    return .success(Verified(claims: Claims(claims), inGrace: inGrace))
}

// MARK: - What is licensed

func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
    bytes.map { b -> String in
        let s = String(b, radix: 16)
        return b < 16 ? "0" + s : s
    }.joined()
}

/// What is being licensed: a site ("domain") or an installed copy ("machine").
public struct Instance: Sendable, Equatable {
    public let kind: String
    public let id: String
    /// Free text shown to the seller, such as "Office laptop".
    public let label: String?

    /// `kind` is "domain" or "machine". A domain is reduced to its bare host.
    public init(kind: String, id: String, label: String? = nil) throws {
        let normalized: String
        switch kind {
        case "domain": normalized = Instance.host(id)
        case "machine": normalized = id.trimmingCharacters(in: .whitespacesAndNewlines)
        default: throw SetupError(message: "The instance type is \"domain\" or \"machine\"")
        }
        guard !normalized.isEmpty else { throw SetupError(message: "The instance ID is empty") }
        self.kind = kind
        self.id = normalized
        self.label = label
    }

    /// A site, from its URL or host: https://www.Shop.example.com/x becomes shop.example.com.
    /// Pass the URL your app is configured with, never a request's Host header (the visitor
    /// controls it).
    public static func domain(_ urlOrHost: String, label: String? = nil) throws -> Instance {
        try Instance(kind: "domain", id: urlOrHost, label: label)
    }

    /// An installed copy: a random ID created on first run and kept in `idFile`, sent as its
    /// SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new machine,
    /// so deactivate on uninstall or sign-out.
    public static func machine(idFile: URL, label: String? = nil) throws -> Instance {
        var seed = ((try? String(contentsOf: idFile, encoding: .utf8)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if seed.isEmpty {
            seed = newSeed()
            try writePrivate(Data(seed.utf8), to: idFile)
        }
        return try Instance(kind: "machine", id: hex(SHA256.hash(data: Data(seed.utf8))), label: label)
    }

    #if canImport(Security)
    /// An installed copy on iOS: the random ID is kept in the Keychain under `service`
    /// (usually your bundle ID). iOS currently keeps Keychain items when an app is deleted,
    /// so a reinstall on the same device is the same machine and takes no new seat. The ID
    /// never moves to another device, not even through a backup.
    public static func machine(keychainService service: String, label: String? = nil) throws -> Instance {
        var seed = Keychain.read(service, "install-id").flatMap { String(data: $0, encoding: .utf8) } ?? ""
        if seed.isEmpty {
            seed = newSeed()
            try Keychain.write(Data(seed.utf8), service, "install-id")
        }
        return try Instance(kind: "machine", id: hex(SHA256.hash(data: Data(seed.utf8))), label: label)
    }
    #endif

    private static func newSeed() -> String {
        var rng = SystemRandomNumberGenerator()
        return hex((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &rng) })
    }

    /// The server's own normalization, so the token's instance always equals ours.
    static func host(_ value: String) -> String {
        var d = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for prefix in ["https://", "http://", "www."] where d.hasPrefix(prefix) {
            d.removeFirst(prefix.count)
        }
        let beforePath = d.split(separator: "/", omittingEmptySubsequences: false).first ?? ""
        return String(beforePath.split(separator: ":", omittingEmptySubsequences: false).first ?? "")
    }
}

// MARK: - Where the license is kept

/// Writes to a temp file beside the target (mode 600, in a folder created mode 700), then
/// replaces the target in one step, so a reader never sees half a write.
func writePrivate(_ data: Data, to url: URL) throws {
    let fm = FileManager.default
    let dir = url.deletingLastPathComponent()
    try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let tmp = dir.appendingPathComponent(".signet-\(UUID().uuidString).tmp")
    guard fm.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
        throw CocoaError(.fileWriteUnknown)
    }
    if rename(tmp.path, url.path) != 0 {
        try? fm.removeItem(at: tmp)
        throw CocoaError(.fileWriteUnknown)
    }
}

/// What is kept between runs: the key, its latest verified token, and when it was last
/// re-checked and last tried, in Unix seconds. Its JSON is the license file of the other
/// Signet SDKs.
public struct StoredLicense: Sendable, Equatable, Codable {
    public var key: String
    public var token: String
    public var checkedAt: Int64
    public var triedAt: Int64

    enum CodingKeys: String, CodingKey {
        case key, token, checkedAt = "checked_at", triedAt = "tried_at"
    }

    public init(key: String, token: String, checkedAt: Int64, triedAt: Int64) {
        self.key = key
        self.token = token
        self.checkedAt = checkedAt
        self.triedAt = triedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func time(_ k: CodingKeys) -> Int64 {
            guard let d = (try? c.decodeIfPresent(Double.self, forKey: k)) ?? nil, d.isFinite, abs(d) < 9e18 else { return 0 }
            return Int64(d)
        }
        key = try c.decode(String.self, forKey: .key)
        token = try c.decode(String.self, forKey: .token)
        checkedAt = time(.checkedAt)
        triedAt = time(.triedAt)
    }

    public func json() -> Data { (try? JSONEncoder().encode(self)) ?? Data() }

    /// nil for anything that isn't a stored license: a damaged file reads as no license.
    public static func from(json: Data) -> StoredLicense? { try? JSONDecoder().decode(StoredLicense.self, from: json) }
}

/// Where the license is kept. Any type with these three methods works (the Keychain, a
/// database row); `StoredLicense.json()` and `from(json:)` give the bytes to keep. It must be
/// safe to call from several threads.
public protocol LicenseStorage: Sendable {
    /// nil when there is none.
    func get() -> StoredLicense?
    func set(_ value: StoredLicense) throws
    func clear() throws
}

/// The license as JSON in one file (mode 600). It holds the license key: keep it with the
/// app's private data, such as Application Support.
public struct FileStorage: LicenseStorage {
    public let url: URL

    public init(url: URL) { self.url = url }

    public func get() -> StoredLicense? { (try? Data(contentsOf: url)).flatMap(StoredLicense.from(json:)) }

    public func set(_ value: StoredLicense) throws { try writePrivate(value.json(), to: url) }

    public func clear() throws {
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }
}

/// Keeps the license in memory only: for tests and one-off tools.
public final class MemoryStorage: LicenseStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var value: StoredLicense?

    public init(_ value: StoredLicense? = nil) { self.value = value }

    public func get() -> StoredLicense? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    public func set(_ value: StoredLicense) {
        lock.lock()
        self.value = value
        lock.unlock()
    }

    public func clear() {
        lock.lock()
        value = nil
        lock.unlock()
    }
}

#if canImport(Security)
/// The license in the Keychain: the place for it on iOS, where an app's files go with the
/// app. `service` is usually your bundle ID. On a Mac, `FileStorage` in Application Support
/// is simpler (the Mac's Keychain can ask the user for access after an unsigned rebuild).
public struct KeychainStorage: LicenseStorage {
    public let service: String
    public let account: String

    public init(service: String, account: String = "license") {
        self.service = service
        self.account = account
    }

    public func get() -> StoredLicense? { Keychain.read(service, account).flatMap(StoredLicense.from(json:)) }

    public func set(_ value: StoredLicense) throws { try Keychain.write(value.json(), service, account) }

    public func clear() throws { try Keychain.delete(service, account) }
}

/// One generic password item per value. On iOS it is readable after the first unlock (so
/// background re-checks work) and stays on this device: a license token belongs to it.
enum Keychain {
    static func query(_ service: String, _ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func read(_ service: String, _ account: String) -> Data? {
        var q = query(service, account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    static func write(_ data: Data, _ service: String, _ account: String) throws {
        var values: [String: Any] = [kSecValueData as String: data]
        #if !os(macOS)  // a Mac's file-based Keychain has no such classes, and never syncs anyway
        values[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        #endif
        var status = SecItemUpdate(query(service, account) as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query(service, account).merging(values) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }

    static func delete(_ service: String, _ account: String) throws {
        let status = SecItemDelete(query(service, account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }
}
#endif

// MARK: - The transport

/// One HTTP request, answered with the status and the body; throw when there was no answer.
public typealias HTTPTransport = @Sendable (URLRequest) async throws -> (Int, Data)

// A redirect is answered as it is: never followed, so never down to http. (Apple's SDK marks
// the handler @Sendable and Linux's doesn't; a near miss would silently follow redirects.)
final class NoRedirects: NSObject, URLSessionTaskDelegate {
    #if canImport(FoundationNetworking)
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    #else
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    #endif
}

private let defaultSession: URLSession = {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 10
    config.timeoutIntervalForResource = 10
    return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
}()

func defaultTransport(_ request: URLRequest) async throws -> (Int, Data) {
    try await withCheckedThrowingContinuation { continuation in
        defaultSession.dataTask(with: request) { data, response, error in
            if let error {
                continuation.resume(throwing: error)
            } else {
                continuation.resume(returning: ((response as? HTTPURLResponse)?.statusCode ?? 0, data ?? Data()))
            }
        }.resume()
    }
}

private let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

func query(_ items: [(String, String)]) -> String {
    items.map { $0.0 + "=" + ($0.1.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "") }.joined(separator: "&")
}

// MARK: - The client

/// The license as checked offline. `grace` still works: show a renewal notice.
public enum LicenseState: String, Sendable {
    case active, grace, expired, unlicensed
}

public struct LicenseStatus: Sendable, Equatable {
    public let state: LicenseState
    /// Set when the state is active or grace.
    public let claims: Claims?
    /// Why a stored token was refused.
    public let reason: Reason?
}

/// What a re-check did.
public enum Recheck: String, Sendable {
    /// A verified token replaced the stored one (renewals and plan changes arrive this way).
    case replace
    /// The stored license was kept: no answer could be trusted (offline, an outage, a proxy
    /// or captive portal, a token that didn't verify).
    case keep
    /// A definitive answer (revoked, refunded, deactivated elsewhere): the license was removed.
    case drop
    /// No license is stored.
    case noLicense = "none"
    /// From `revalidateIfDue`: not time yet.
    case notDue = "not-due"
}

/// The newest release, offered when it is newer than the running version.
public struct Update: Sendable, Equatable {
    public let latest: String
    /// Absolute, and valid for 15 minutes: download right away.
    public let downloadURL: String
    public let changelog: String?
    /// A platform build's own update signature (Sparkle's edSignature, Tauri's .sig): yours
    /// to verify before installing.
    public let signature: String?
    /// The whole answer, including metadata such as "mandatory".
    public let raw: [String: JSONValue]
}

// The only two 404 answers that mean "not licensed here" (spec, Re-checking).
private let dropping: Set<String> = ["Instance not activated", "Unknown license key for this product"]

/// Activates, checks, re-checks, deactivates and finds updates for one product on one site
/// or machine. Safe to use from several tasks.
public final class LicenseClient: @unchecked Sendable {
    public static let version = "1.0.0"

    let base: String
    let product: String
    let publicKey: LicensePublicKey
    let transport: HTTPTransport
    public let instance: Instance
    public let storage: any LicenseStorage

    /// - Parameters:
    ///   - serverURL: your account's server URL from the console, for example
    ///     https://api.example.com/t/acme (append /sandbox while developing).
    ///   - product: the product's ID.
    ///   - publicKey: the live public key, 64 hex characters, written into your code. Never
    ///     fetch it at runtime, and never read it from a file or setting the user can edit.
    ///   - transport: optional, your own HTTP for a proxy or your own certificates. The
    ///     default times out after 10 seconds and follows no redirects.
    public init(serverURL: String, product: String, publicKey: String, instance: Instance,
                storage: any LicenseStorage, transport: HTTPTransport? = nil) throws {
        let parts = URLComponents(string: serverURL)
        let scheme = parts?.scheme?.lowercased() ?? ""
        let host = parts?.host?.lowercased() ?? ""
        let local = ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)
        guard !host.isEmpty, scheme == "https" || (scheme == "http" && local) else {
            throw SetupError(message: "The server URL must use https (http is allowed for localhost only)")
        }
        guard !product.isEmpty else { throw SetupError(message: "The product ID is empty") }
        self.publicKey = try LicensePublicKey(hex: publicKey)
        // Appended to as given: resolving against the host would lose /t/<account>.
        var base = serverURL
        while base.hasSuffix("/") { base.removeLast() }
        self.base = base
        self.product = product
        self.instance = instance
        self.storage = storage
        self.transport = transport ?? { try await defaultTransport($0) }
    }

    /// Checks a token against this client's key, product and instance.
    public func verify(_ token: String) -> Result<Verified, Reason> {
        verifyToken(token, publicKey: publicKey, product: product, instance: instance.id)
    }

    /// Activates this site or machine and stores the license. On refusal it throws a
    /// `LicenseError` with a sentence to show the user, and nothing is stored.
    @discardableResult
    public func activate(key: String, email: String? = nil) async throws -> Claims {
        let key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        let (status, answer) = await call("POST", "/v1/activate", payload(key: key, email: email))
        guard status == 200 else { throw refusal(status, answer) }
        let token = answer?.objectValue?["token"]?.stringValue ?? ""
        guard case .success(let verified) = verify(token) else {
            throw LicenseError(status: 200, detail: "The server's answer couldn't be verified. Nothing was stored.")
        }
        let t = Int64(Date().timeIntervalSince1970)
        do { try storage.set(StoredLicense(key: key, token: token, checkedAt: t, triedAt: t)) } catch {
            throw LicenseError(status: 0, detail: "The license file couldn't be written (\(error.localizedDescription)).")
        }
        return verified.claims
    }

    /// The stored license, checked offline. Call it as often as you like: no network.
    public func status() -> LicenseStatus {
        guard let s = storage.get() else { return LicenseStatus(state: .unlicensed, claims: nil, reason: nil) }
        switch verify(s.token) {
        case .success(let v): return LicenseStatus(state: v.inGrace ? .grace : .active, claims: v.claims, reason: nil)
        case .failure(let r): return LicenseStatus(state: r == .expired ? .expired : .unlicensed, claims: nil, reason: r)
        }
    }

    /// Gates features on entitlements from a verified token, never on a flag the user can edit.
    public func hasEntitlement(_ name: String) -> Bool {
        status().claims?.entitlements.contains(name) ?? false
    }

    /// The background re-check: replaces the token, keeps it, or drops the license exactly as
    /// the spec's table says. Server trouble never removes a license.
    @discardableResult
    public func revalidate() async -> Recheck {
        guard let s = storage.get() else { return .noLicense }
        let t = Int64(Date().timeIntervalSince1970)
        // ponytail: storage errors here are ignored; the stored license stays as it was and the
        // next re-check tries again. Claim the attempt first, so callers arriving during a slow
        // check don't all repeat it.
        var attempt = s
        attempt.triedAt = t
        try? storage.set(attempt)
        let (status, answer) = await call("POST", "/v1/validate", payload(key: s.key, email: nil))
        let action = LicenseClient.decideValidate(status: status, body: answer) {
            if case .success = self.verify($0) { return true } else { return false }
        }
        switch action {
        case .replace:
            let token = answer?.objectValue?["token"]?.stringValue ?? ""
            try? storage.set(StoredLicense(key: s.key, token: token, checkedAt: t, triedAt: t))
        case .drop:
            try? storage.clear()
        default:
            break
        }
        return action
    }

    /// For startup or a timer: re-checks once `everyDays` have passed since the last success
    /// (the spec asks for 3 to 7), and retries a failed attempt after 6 hours. Cheap when
    /// nothing is due.
    @discardableResult
    public func revalidateIfDue(everyDays: Double = 5) async -> Recheck {
        guard let s = storage.get() else { return .noLicense }
        let now = Date().timeIntervalSince1970
        if now - Double(s.checkedAt) < everyDays * 86400 || now - Double(s.triedAt) < 6 * 3600 { return .notDue }
        return await revalidate()
    }

    /// Frees this seat. The local license is removed when the server confirms (or says it
    /// wasn't active); on a network failure it throws and keeps the license, so the user can
    /// retry.
    public func deactivate() async throws {
        guard let s = storage.get() else { return }
        let (status, answer) = await call("POST", "/v1/deactivate", payload(key: s.key, email: nil))
        guard status == 200 || status == 404 else { throw refusal(status, answer) }
        do { try storage.clear() } catch {
            throw LicenseError(status: 0, detail: "The license file couldn't be written (\(error.localizedDescription)).")
        }
    }

    /// The newest release when it is newer than `currentVersion`, else nil. Pass `target`
    /// (for example "darwin-aarch64") for that platform's build and its `signature`. Throws a
    /// `LicenseError` when the license can't get updates (expired, revoked, refunded).
    public func checkForUpdate(currentVersion: String, channel: String = "stable", target: String? = nil) async throws -> Update? {
        guard let s = storage.get() else { return nil }
        var items = [("product", product), ("version", currentVersion), ("channel", channel)]
        if let target { items.append(("target", target)) }
        let (status, answer) = await call("GET", "/v1/update?" + query(items), nil, headers: ["X-License-Key": s.key])
        if status == 404 { return nil } // nothing published yet, or no build for this platform
        guard status == 200 else { throw refusal(status, answer) }
        guard var m = answer?.objectValue, let latest = m["latest"]?.stringValue, var link = m["download_url"]?.stringValue,
              LicenseClient.compareVersions(latest, currentVersion) > 0 else { return nil }
        // Relative to the account URL: appended like every path here, never resolved against the host.
        let lower = link.lowercased()
        if !lower.hasPrefix("https://") && !lower.hasPrefix("http://") { link = base + link }
        m["download_url"] = .string(link)
        return Update(latest: latest, downloadURL: link, changelog: m["changelog"]?.stringValue,
                      signature: m["signature"]?.stringValue, raw: m)
    }

    /// The Sparkle feed for this license: give it to Sparkle from your updater delegate's
    /// `feedURLString(for:)`, so the key never sits in Info.plist. nil until a license is
    /// activated.
    public func sparkleFeedURL(channel: String = "stable") -> URL? {
        guard let s = storage.get() else { return nil }
        return URL(string: base + "/v1/update/appcast.xml?" + query([("product", product), ("license_key", s.key), ("channel", channel)]))
    }

    /// The spec's re-check table: status 0 is a network error, body the parsed JSON (a
    /// string when it wasn't JSON). Only definitive verdicts remove a license: an answer
    /// that can't be verified is no answer.
    static func decideValidate(status: Int, body: JSONValue?, verifies: (String) -> Bool) -> Recheck {
        guard let m = body?.objectValue else { return .keep }
        if status == 200 {
            switch m["status"]?.stringValue ?? "" {
            case "revoked", "refunded":
                return .drop
            case "ok":
                if let token = m["token"]?.stringValue, verifies(token) { return .replace }
                return .keep
            default:
                return .keep
            }
        }
        if status == 404, let detail = m["detail"]?.stringValue, dropping.contains(detail) { return .drop }
        return .keep
    }

    // MARK: Versions

    enum PreRelease: Comparable {
        case number(UInt64) // numbers sort before text, as in semver
        case text(String)
    }

    /// -1, 0 or 1. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and a pre-release below its
    /// release (2.0.0-beta < 2.0.0). A leading v and build metadata (+...) are ignored.
    public static func compareVersions(_ a: String, _ b: String) -> Int {
        func order<T: Comparable>(_ x: [T], _ y: [T]) -> Int { x == y ? 0 : (x.lexicographicallyPrecedes(y) ? -1 : 1) }
        let (na, ra, pa) = versionKey(a)
        let (nb, rb, pb) = versionKey(b)
        let n = order(na, nb)
        if n != 0 { return n }
        if ra != rb { return ra ? 1 : -1 }
        return order(pa, pb)
    }

    static func versionKey(_ value: String) -> ([UInt64], Bool, [PreRelease]) {
        func isDigit(_ c: Character) -> Bool { c.isASCII && c.isNumber }
        var v = Substring(value.trimmingCharacters(in: .whitespacesAndNewlines))
        while let f = v.first, f == "v" || f == "V" { v = v.dropFirst() }
        v = v.split(separator: "+", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        let main: Substring
        let pre: Substring
        if let dash = v.firstIndex(of: "-") {
            main = v[..<dash]
            pre = v[v.index(after: dash)...]
        } else {
            main = v
            pre = ""
        }
        var numbers = main.split(separator: ".", omittingEmptySubsequences: false).map { part -> UInt64 in
            guard !part.isEmpty, part.allSatisfy(isDigit) else { return 0 }
            return UInt64(part) ?? .max
        }
        while numbers.last == 0 { numbers.removeLast() }
        var parts: [PreRelease] = []
        var rest = pre
        while let first = rest.first {
            let digits = isDigit(first)
            let run = rest.prefix { isDigit($0) == digits }
            parts.append(digits ? .number(UInt64(run) ?? .max) : .text(String(run)))
            rest = rest.dropFirst(run.count)
        }
        return (numbers, pre.isEmpty, parts)
    }

    // MARK: Internals

    func payload(key: String, email: String?) -> Data {
        var inst: [String: String] = ["type": instance.kind, "id": instance.id]
        if let label = instance.label { inst["label"] = label }
        var body: [String: Any] = ["license_key": key, "product": product, "instance": inst]
        if let email, !email.isEmpty { body["email"] = email }
        return (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
    }

    /// The status (0 when there was no answer) and the body: parsed JSON, or the text when it
    /// wasn't JSON.
    func call(_ method: String, _ path: String, _ json: Data?, headers: [String: String] = [:]) async -> (Int, JSONValue?) {
        guard let url = URL(string: base + path) else { return (0, nil) }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("signet-license-swift/\(LicenseClient.version)", forHTTPHeaderField: "User-Agent")
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        if let json {
            request.httpBody = json
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        guard let result = try? await transport(request) else { return (0, nil) }
        return (result.0, JSONValue.parse(result.1) ?? .string(String(decoding: result.1, as: UTF8.self)))
    }

    func refusal(_ status: Int, _ body: JSONValue?) -> LicenseError {
        let detail = body?.objectValue?["detail"]?.stringValue ?? ""
        switch status {
        case 0: return LicenseError(status: 0, detail: "Couldn't reach the license server. Try again later.")
        case 429: return LicenseError(status: 429, detail: detail.isEmpty ? "Too many attempts. Wait a minute and try again." : detail)
        case 500...: return LicenseError(status: status, detail: "The license server is having trouble. Try again later.")
        default: return LicenseError(status: status, detail: detail.isEmpty ? "The license server refused (\(status))." : detail)
        }
    }
}
