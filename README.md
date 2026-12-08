# Signet Swift SDK

[Signet](https://signetzero.com/) licensing for Swift apps: Mac apps (with a Sparkle update feed), iOS apps, command-line
tools and servers. Activate a key, check it offline whenever you like, re-check it in
the background, free the seat, and find updates.

Setup, from the console to the first check, is in the [Swift SDK guide](https://signetzero.com/docs/sdks/swift-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. Tokens are verified with CryptoKit (on Linux, Apple's
swift-crypto, the same API). macOS 12, iOS 15 or Linux, Swift 5.9 or newer.

## Install

Add the package in Xcode (File, Add Package Dependencies) with the URL
`https://github.com/signetzero/signet-swift`, or as a `.package(url: "https://github.com/signetzero/signet-swift", from: "1.0.0")`
entry, and depend on the `SignetLicense` product.

## Quick start (a Mac app or command-line tool)

```swift
import Foundation
import SignetLicense

// In your code, never in a file or setting the user can edit.
let licensePublicKey = "<64 hex characters>"

func makeLicense() throws -> LicenseClient {
    let data = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("My App")
    return try LicenseClient(
        serverURL: "https://api.example.com/t/your-account", // from the console (Settings)
        product: "my-app",                                   // the product's ID
        publicKey: licensePublicKey,
        instance: .machine(idFile: data.appendingPathComponent("install-id")), // a random ID kept in that file
        storage: FileStorage(url: data.appendingPathComponent("license.json")))
}

func run(_ license: LicenseClient, key: String) async {
    // Activation (a sheet, a command)
    do { try await license.activate(key: key) } catch { print(error) } // a sentence written for the user

    // Whenever you need it: offline, instant
    let status = license.status() // active, grace, expired or unlicensed
    if license.hasEntitlement("pro") {
        // premium features
    }
    if status.state == .grace {
        // show a renewal notice
    }

    // At launch or on a timer: only calls the server when a re-check is due
    await license.revalidateIfDue()
}
```

`Instance.machine` creates a random ID on first run and sends its SHA-256: no hostnames,
MAC addresses or serials. A reinstall that loses the file counts as a new machine, so
call `deactivate()` from a "sign out" or "remove license" command. For something served
on a domain (a Vapor app), use `Instance.domain(configuredURL)`: it reduces the URL to the
bare host the same way the server does. Pass the URL your app is configured with, never
a request's `Host` header (the visitor controls it).

`LicenseClient` is `Sendable`: keep one for the app and use it from any task.
`status()` and `hasEntitlement(_:)` never touch the network.

## iOS apps

On iOS an app's files are deleted with the app, so keep both the license and the install
ID in the Keychain:

```swift
func makeLicense(bundleID: String) throws -> LicenseClient {
    try LicenseClient(
        serverURL: "https://api.example.com/t/your-account", // from the console (Settings)
        product: "my-app",                                   // the product's ID
        publicKey: licensePublicKey,
        instance: .machine(keychainService: bundleID),       // the same machine after a reinstall
        storage: KeychainStorage(service: bundleID))
}
```

iOS currently keeps Keychain items when an app is deleted, so reinstalling on the same
device takes no new seat. Both items stay on the device: a backup restored to a new phone
starts unlicensed, and the buyer activates again (free the old phone's seat from the
customer portal, or call `deactivate()` from a "remove license" button first). Items are
readable after the first unlock, so a re-check from a background task works.

Call `await license.revalidateIfDue()` when the app becomes active (`scenePhase` turning
`.active`); it only reaches the server when a re-check is due. iOS apps update through
the App Store or your device management, so `sparkleFeedURL` is for Macs only.

**App Store rules:** Apple generally requires In-App Purchase to unlock features or
content in an App Store app. License keys fit business and enterprise apps (custom apps
through Apple Business Manager, in-house apps), apps installed outside the App Store
where that's allowed, and apps where a customer uses what they bought elsewhere where
the rules permit it. The rules vary by region and change often: read section 3.1 of the
App Review Guidelines before you ship.

## Updates with Sparkle

[Desktop update feeds](https://signetzero.com/docs/releases/desktop-update-feeds/) covers the console side.

Signet serves a Sparkle appcast per license, offering the release's `macos` build with
your own `edSignature`. Hand Sparkle the feed from its delegate, so the key never sits in
`Info.plist`:

```swift
final class Updates: NSObject, SPUUpdaterDelegate {
    let license: LicenseClient
    init(license: LicenseClient) { self.license = license }

    func feedURLString(for updater: SPUUpdater) -> String? {
        license.sparkleFeedURL()?.absoluteString // nil until a license is active
    }
}
```

Sparkle compares `sparkle:version` with the app's `CFBundleVersion`, so keep the build
number equal to the version.

Without Sparkle, ask for the newest release yourself:

```swift
func checkUpdate(_ license: LicenseClient, version: String) async {
    do {
        if let update = try await license.checkForUpdate(currentVersion: version) {
            print("\(update.latest) is out") // update.downloadURL is valid for 15 minutes: download right away
        }
    } catch {
        print(error) // the license can't get updates (expired, revoked)
    }
}
```

Versions compare numerically (1.10.0 is newer than 1.9.2) and a pre-release sorts below
its release (2.0.0-beta is older than 2.0.0). A platform build is asked for with
`target`, for example `checkForUpdate(currentVersion: version, target: "darwin-aarch64")`;
its `signature` is yours to verify before installing.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed attempt is
  retried after 6 hours. The attempt is recorded before the call, so several processes
  starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The default
  transport times out after 10 seconds and follows no redirects.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** a signature with a non-canonical `S` is refused, whatever
  the platform's Ed25519 does.

## Where to keep the license

`FileStorage` writes JSON (mode 600) and replaces the file in one step, so a reader never
sees half a write. It holds the license key, so keep it with the app's private data
(Application Support; a sandboxed app's container works as is). The file has the same
format as the other Signet SDKs'. `KeychainStorage` keeps the same JSON in the Keychain
(see iOS apps). To keep it anywhere else, implement `LicenseStorage` (`get`, `set`,
`clear`); `StoredLicense.json()` and `from(json:)` give the bytes to keep.

For a proxy or your own certificates, pass `transport:` a function that takes a
`URLRequest` and returns `(status, body)`, throwing when there was no answer.

## A note on native code

A compiled app is harder to change than a script, but a user who patches it can still
remove any check. What this stops is the common case: a key shared between machines, a
refunded copy that keeps working, a copy installed past its seats. Keep the public key in
your code (not in a config file or setting the user can change), so nobody can swap in
their own and sign their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
swift test
```

The tests run the kit's vectors (`testdata/test-vectors.json`, a copy of the kit's vectors),
tokens signed for the edges (grace, lifetime, a malleable S + L), then drive the client
against a scripted transport. With `SIGNET_E2E` set to the data folder of a running
`scripts/sdk_e2e_server.py`, they also run end to end: the sandbox test keys, then a
live license through update, download, the Sparkle feed and revocation. GitHub Actions
runs both on Linux, macOS and the iOS simulator (`.github/workflows/swift-sdk.yml`); on
the simulator, `TEST_RUNNER_SIGNET_E2E` passes the folder through `xcodebuild test`. The
simulator gives the Keychain only to tests inside an app, so there the Keychain test is
skipped; macOS runs it.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
