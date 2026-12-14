import Foundation
import SantaCore

enum VerifyError: Error, CustomStringConvertible {
    case failed(String)

    var description: String {
        switch self {
        case .failed(let msg): return msg
        }
    }
}

func require(_ condition: @autoclosure () -> Bool, _ message: String) throws {
    if !condition() {
        throw VerifyError.failed(message)
    }
}

@main
struct SantaCoreVerifyMain {
    static func main() async {
        do {
            try await runAllChecks()
            print("ALL 5 VERIFICATION CHECKS PASSED")
        } catch {
            fputs("VERIFICATION FAILED: \(error)\n", stderr)
            exit(1)
        }
    }

    static func runAllChecks() async throws {
        // 1. Real system binary inspection
        let inspector = CodeSignInspector()
        let lsInfo = try inspector.inspect(path: "/bin/ls")
        try require(lsInfo.fileName == "ls", "Expected fileName ls, got \(lsInfo.fileName)")
        try require(lsInfo.sha256.count == 64, "Expected 64-char sha256")
        try require(lsInfo.isCodeSigned, "Expected /bin/ls to be code signed")
        try require(!lsInfo.signingID.isEmpty, "Expected non-empty signingID")
        try require(!lsInfo.cdHash.isEmpty, "Expected non-empty cdHash")
        try require(!lsInfo.architectures.isEmpty, "Expected architectures")
        print("[PASS] 1/5 CodeSignInspector (/bin/ls sha256=\(lsInfo.sha256.prefix(12))... archs=\(lsInfo.architectures.joined(separator: ",")))")

        // 2. Missing path error handling
        var missingThrew = false
        do {
            _ = try inspector.inspect(path: "/nonexistent/path/to/binary")
        } catch BinaryInspectorError.fileNotFound {
            missingThrew = true
        }
        try require(missingThrew, "Expected BinaryInspectorError.fileNotFound")
        print("[PASS] 2/5 CodeSignInspector missing-path error")

        // 3. ProfileExporter (.mobileconfig + FileAccessPolicy.plist)
        let exporter = ProfileExporter()
        let faa = SantaStore.defaultFAAPolicy()
        let profile = SantaConfigurationProfile(
            organizationName: "Test Org",
            profileDisplayName: "Santa Policy",
            profileIdentifier: "com.test.santa",
            clientMode: .lockdown,
            syncBaseURL: "http://127.0.0.1:8444/api/santa",
            includeInlineFAA: true
        )
        let faaData = try exporter.exportFileAccessPolicyPlist(from: faa)
        let faaParsed = try PropertyListSerialization.propertyList(from: faaData, format: nil) as? [String: Any]
        try require(faaParsed?["Version"] as? String == "v0.1", "Invalid FAA Version")
        let watchItems = faaParsed?["WatchItems"] as? [String: Any]
        try require(watchItems?["SSHPrivateKeys"] != nil, "Missing SSHPrivateKeys WatchItem")

        let mcData = try exporter.exportMobileConfig(profile: profile, faaPolicy: faa)
        let mcParsed = try PropertyListSerialization.propertyList(from: mcData, format: nil) as? [String: Any]
        try require(mcParsed?["PayloadType"] as? String == "Configuration", "Invalid PayloadType")
        try require(mcParsed?["PayloadOrganization"] as? String == "Test Org", "Invalid PayloadOrganization")
        print("[PASS] 3/5 ProfileExporter (.mobileconfig + FileAccessPolicy.plist)")

        // 4. SantaStore rule lifecycle & JSON import deduplication
        let tempRuleURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("santa-verify-rules-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempRuleURL) }

        let ruleStore = SantaStore(storageURL: tempRuleURL)
        let initialCount = await ruleStore.rules().count
        let sampleJSON = """
        {
          "rules": [
            {
              "rule_type": "BINARY",
              "policy": "BLOCKLIST",
              "identifier": "\(String(repeating: "f", count: 64))",
              "custom_msg": "Denied test binary"
            }
          ]
        }
        """
        let imported1 = try await ruleStore.importRulesJSON(Data(sampleJSON.utf8))
        let count1 = await ruleStore.rules().count
        let imported2 = try await ruleStore.importRulesJSON(Data(sampleJSON.utf8))
        let count2 = await ruleStore.rules().count
        try require(imported1 == 1 && imported2 == 1, "Expected 1 imported rule each time")
        try require(count1 == initialCount + 1 && count2 == initialCount + 1, "Expected rule deduplication")
        print("[PASS] 4/5 SantaStore rule CRUD & JSON deduplication")

        // 5. Embedded SantaSyncServer 4-stage loopback TCP sync
        let tempSyncURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("santa-verify-sync-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempSyncURL) }

        let syncStore = SantaStore(storageURL: tempSyncURL)
        await syncStore.setClientMode(.lockdown)
        let server = SantaSyncServer(store: syncStore)
        let port = try await server.start(port: 0, bindLoopbackOnly: true)
        defer { Task { await server.stop() } }

        let machineID = "MAC-VERIFY-01"
        let baseURL = "http://127.0.0.1:\(port)/api/santa"

        let preflightData = try await post(
            url: "\(baseURL)/preflight/\(machineID)",
            payload: SyncPreflightRequest(
                serialNum: "SN12345",
                hostname: "verify-mac.local",
                osVersion: "15.8",
                santaVersion: "2025.1",
                primaryUser: "alice",
                clientMode: "MONITOR"
            )
        )
        let preflightResp = try JSONDecoder().decode(SyncPreflightResponse.self, from: preflightData)
        try require(preflightResp.clientMode == "LOCKDOWN", "Expected LOCKDOWN mode override")

        _ = try await post(
            url: "\(baseURL)/eventupload/\(machineID)",
            payload: SyncEventUploadRequest(events: [
                SyncEventDTO(
                    fileSha256: String(repeating: "b", count: 64),
                    filePath: "/tmp/evil",
                    fileName: "evil",
                    executingUser: "alice",
                    executionTime: Date().timeIntervalSince1970,
                    decision: "DENY_UNKNOWN",
                    teamId: "BADTEAM1"
                )
            ])
        )

        let ruleData = try await post(
            url: "\(baseURL)/ruledownload/\(machineID)",
            payload: SyncRuleDownloadRequest()
        )
        let ruleResp = try JSONDecoder().decode(SyncRuleDownloadResponse.self, from: ruleData)
        try require(ruleResp.rules.count == 2, "Expected 2 default rules downloaded")

        let postData = try await post(
            url: "\(baseURL)/postflight/\(machineID)",
            payload: SyncPostflightRequest(rulesReceived: ruleResp.rules.count, rulesProcessed: ruleResp.rules.count)
        )
        let postResp = try JSONDecoder().decode(SyncPostflightResponse.self, from: postData)
        try require(postResp.status == "ok", "Expected postflight ok")

        let storedEvents = await syncStore.events()
        try require(storedEvents.count == 1 && storedEvents.first?.fileName == "evil", "Expected uploaded event stored")
        let endpoints = await syncStore.endpoints()
        try require(endpoints.first?.hostname == "verify-mac.local", "Expected endpoint recorded")
        print("[PASS] 5/5 SantaSyncServer 4-stage loopback HTTP sync (port \(port))")
    }

    static func post<T: Encodable>(url: String, payload: T) async throws -> Data {
        var req = URLRequest(url: URL(string: url)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(payload)
        let (data, resp) = try await URLSession.shared.data(for: req)
        let http = resp as? HTTPURLResponse
        try require(http?.statusCode == 200, "Expected HTTP 200, got \(http?.statusCode ?? -1)")
        return data
    }
}
