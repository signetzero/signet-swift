// The README's code samples, compiled with the tests so they can't drift from the API.
// Kept word for word with README.md (the Sparkle one needs Sparkle, so it isn't here).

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

#if canImport(Security)
func makeLicense(bundleID: String) throws -> LicenseClient {
    try LicenseClient(
        serverURL: "https://api.example.com/t/your-account", // from the console (Settings)
        product: "my-app",                                   // the product's ID
        publicKey: licensePublicKey,
        instance: .machine(keychainService: bundleID),       // the same machine after a reinstall
        storage: KeychainStorage(service: bundleID))
}
#endif

func checkUpdate(_ license: LicenseClient, version: String) async {
    do {
        if let update = try await license.checkForUpdate(currentVersion: version) {
            print("\(update.latest) is out") // update.downloadURL is valid for 15 minutes: download right away
        }
    } catch {
        print(error) // the license can't get updates (expired, revoked)
    }
}
