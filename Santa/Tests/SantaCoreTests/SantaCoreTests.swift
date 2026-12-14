import Foundation
import XCTest
@testable import SantaCore

final class SantaCoreTests: XCTestCase {
    func testInspectSystemBinary() throws {
        let inspector = CodeSignInspector()
        let result = try inspector.inspect(path: "/bin/ls")

        XCTAssertEqual(result.fileName, "ls")
        XCTAssertEqual(result.sha256.count, 64)
        XCTAssertTrue(result.isCodeSigned)
        XCTAssertFalse(result.signingID.isEmpty)
        XCTAssertFalse(result.cdHash.isEmpty)
        XCTAssertFalse(result.architectures.isEmpty)
    }

    func testInspectMissingPathThrows() {
        let inspector = CodeSignInspector()
        XCTAssertThrowsError(try inspector.inspect(path: "/nonexistent/path/to/binary")) { error in
            XCTAssertTrue(error is BinaryInspectorError)
        }
    }

    func testExportProfilesAndValidatePlist() throws {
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
        XCTAssertEqual(faaParsed?["Version"] as? String, "v0.1")
        let watchItems = faaParsed?["WatchItems"] as? [String: Any]
        XCTAssertNotNil(watchItems?["SSHPrivateKeys"])

        let mobileConfigData = try exporter.exportMobileConfig(profile: profile, faaPolicy: faa)
        let mcParsed = try PropertyListSerialization.propertyList(from: mobileConfigData, format: nil) as? [String: Any]
        XCTAssertEqual(mcParsed?["PayloadType"] as? String, "Configuration")
        XCTAssertEqual(mcParsed?["PayloadOrganization"] as? String, "Test Org")
        let content = mcParsed?["PayloadContent"] as? [[String: Any]]
        XCTAssertEqual(content?.count, 1)
    }

    func testStoreRuleLifecycle() async throws {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("santa-suite-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let store = SantaStore(storageURL: tempURL)
        let initialCount = await store.rules().count

        let json = """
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
        let imported = try await store.importRulesJSON(Data(json.utf8))
        XCTAssertEqual(imported, 1)
        let countAfterFirst = await store.rules().count
        XCTAssertEqual(countAfterFirst, initialCount + 1)

        // Importing same rule again should update in place rather than duplicate.
        let importedAgain = try await store.importRulesJSON(Data(json.utf8))
        XCTAssertEqual(importedAgain, 1)
        let countAfterSecond = await store.rules().count
        XCTAssertEqual(countAfterSecond, initialCount + 1)
    }

    func testSyncServerEndToEndCycle() async throws {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("santa-sync-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let store = SantaStore(storageURL: tempURL)
        await store.setClientMode(.lockdown)
        let server = SantaSyncServer(store: store)
        let port = try await server.start(port: 0, bindLoopbackOnly: true)
        defer {
            Task { await server.stop() }
        }

        let machineID = "MAC-UNIT-TEST-01"
        let baseURL = "http://127.0.0.1:\(port)/api/santa"

        // 1. Preflight
        let preflightReq = SyncPreflightRequest(
            serialNum: "SN12345",
            hostname: "test-mac.local",
            osVersion: "15.8",
            santaVersion: "2025.1",
            primaryUser: "alice",
            clientMode: "MONITOR"
        )
        let preflightData = try await post(url: "\(baseURL)/preflight/\(machineID)", payload: preflightReq)
        let preflightResp = try JSONDecoder().decode(SyncPreflightResponse.self, from: preflightData)
        XCTAssertEqual(preflightResp.clientMode, "LOCKDOWN")

        // 2. EventUpload
        let eventReq = SyncEventUploadRequest(events: [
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
        _ = try await post(url: "\(baseURL)/eventupload/\(machineID)", payload: eventReq)

        // 3. RuleDownload
        let ruleData = try await post(url: "\(baseURL)/ruledownload/\(machineID)", payload: SyncRuleDownloadRequest())
        let ruleResp = try JSONDecoder().decode(SyncRuleDownloadResponse.self, from: ruleData)
        XCTAssertEqual(ruleResp.rules.count, 2)

        // 4. Postflight
        let postData = try await post(
            url: "\(baseURL)/postflight/\(machineID)",
            payload: SyncPostflightRequest(rulesReceived: ruleResp.rules.count, rulesProcessed: ruleResp.rules.count)
        )
        let postResp = try JSONDecoder().decode(SyncPostflightResponse.self, from: postData)
        XCTAssertEqual(postResp.status, "ok")

        let storedEvents = await store.events()
        XCTAssertEqual(storedEvents.count, 1)
        XCTAssertEqual(storedEvents.first?.fileName, "evil")
        let endpoints = await store.endpoints()
        XCTAssertEqual(endpoints.first?.hostname, "test-mac.local")
    }

    private func post<T: Encodable>(url: String, payload: T) async throws -> Data {
        var req = URLRequest(url: URL(string: url)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(payload)
        let (data, resp) = try await URLSession.shared.data(for: req)
        let http = resp as? HTTPURLResponse
        XCTAssertEqual(http?.statusCode, 200)
        return data
    }
}
