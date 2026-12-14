import AppKit
import Foundation
import Observation
import SantaCore
import UniformTypeIdentifiers

public enum SuiteSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case inspector = "Binary Inspector"
    case rules = "Rules"
    case faa = "File Access (FAA)"
    case events = "Events & Telemetry"
    case syncAndProfiles = "Sync & Profiles"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .overview: return "shield.checkered"
        case .inspector: return "doc.text.magnifyingglass"
        case .rules: return "checklist"
        case .faa: return "lock.doc"
        case .events: return "waveform.path.ecg"
        case .syncAndProfiles: return "antenna.radiowaves.left.and.right"
        }
    }
}

@MainActor
@Observable
public final class SantaSuiteState {
    public let store: SantaStore
    public let syncServer: SantaSyncServer
    public let inspector = CodeSignInspector()
    public let cliBridge = SantaCLIBridge()
    public let exporter = ProfileExporter()

    public var selectedSection: SuiteSection = .overview
    public var runtimeStatus = SantaRuntimeStatus()
    public var rules: [SantaRule] = []
    public var events: [SantaEvent] = []
    public var faaPolicy = FileAccessPolicyConfig()
    public var profile = SantaConfigurationProfile()
    public var endpoints: [ConnectedEndpoint] = []
    public var syncLogs: [SyncLogEntry] = []

    public var syncServerPort: UInt16 = 8444
    public var bindLoopbackOnly: Bool = true
    public var cleanSyncNext: Bool = false
    public var syncServerState: SyncServerState = .stopped

    public var latestInspection: BinaryInspectionResult?
    public var latestSantactlFileInfoJSON: String?
    public var inspectionError: String?
    public var bannerMessage: String?

    public init() {
        let store = SantaStore()
        self.store = store
        self.syncServer = SantaSyncServer(store: store)
    }

    public func bootstrap() async {
        await syncServer.setHandlers(
            onStateChange: { [weak self] newState in
                Task { @MainActor in
                    self?.syncServerState = newState
                }
            },
            onActivity: { [weak self] in
                Task { @MainActor in
                    await self?.reloadFromStore()
                }
            }
        )

        await reloadFromStore()
        await refreshRuntimeStatus()
        await startSyncServerIfNeeded()
    }

    public func reloadFromStore() async {
        let snap = await store.currentSnapshot()
        rules = snap.rules
        events = snap.events
        faaPolicy = snap.faaPolicy
        profile = snap.profile
        syncServerPort = snap.syncServerPort
        cleanSyncNext = snap.syncServerCleanSyncNext
        endpoints = snap.endpoints
        syncLogs = snap.syncLogs
    }

    public func refreshRuntimeStatus() async {
        runtimeStatus = await cliBridge.fetchStatus()
    }

    public func startSyncServerIfNeeded() async {
        if case .running = syncServerState { return }
        await startSyncServer()
    }

    public func startSyncServer() async {
        do {
            let port = try await syncServer.start(port: syncServerPort, bindLoopbackOnly: bindLoopbackOnly)
            syncServerState = .running(port: port)
            bannerMessage = "Embedded Santa Sync Server listening on 127.0.0.1:\(port)"
        } catch {
            syncServerState = .failed(error.localizedDescription)
            bannerMessage = "Sync Server failed to start: \(error.localizedDescription)"
        }
    }

    public func stopSyncServer() async {
        await syncServer.stop()
        syncServerState = .stopped
        bannerMessage = "Embedded Santa Sync Server stopped."
    }

    public func updateClientMode(_ mode: SantaClientMode) async {
        await store.setClientMode(mode)
        await reloadFromStore()
    }

    public func updateSyncPort(_ port: UInt16) async {
        await store.setSyncServerPort(port)
        await reloadFromStore()
        if case .running = syncServerState {
            await startSyncServer()
        }
    }

    public func setCleanSyncNext(_ value: Bool) async {
        await store.setCleanSyncNext(value)
        await reloadFromStore()
    }

    // MARK: - Binary Inspection

    public func inspectBinary(at path: String) async {
        inspectionError = nil
        latestSantactlFileInfoJSON = nil
        do {
            let result = try inspector.inspect(path: path)
            latestInspection = result
            if runtimeStatus.isInstalled {
                latestSantactlFileInfoJSON = await cliBridge.fetchFileInfoJSON(path: result.executablePath)
            }
        } catch {
            inspectionError = error.localizedDescription
        }
    }

    public func pickAndInspectBinary() {
        let panel = NSOpenPanel()
        panel.title = "Select macOS Application or Binary to Inspect"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.application, .executable, .unixExecutable, .item]
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                await inspectBinary(at: url.path)
            }
        }
    }

    // MARK: - Rules

    public func saveRule(_ rule: SantaRule) async {
        await store.upsertRule(rule)
        await reloadFromStore()
    }

    public func deleteRule(_ rule: SantaRule) async {
        await store.deleteRule(id: rule.id)
        await reloadFromStore()
    }

    public func createRuleFromInspection(
        _ inspection: BinaryInspectionResult,
        ruleType: SantaRuleType,
        policy: SantaRulePolicy
    ) async {
        let identifier: String
        switch ruleType {
        case .binary:
            identifier = inspection.sha256
        case .cdHash:
            identifier = inspection.cdHash
        case .teamID:
            identifier = inspection.teamID
        case .signingID:
            identifier = inspection.qualifiedSigningID
        case .certificate:
            identifier = inspection.certificates.first?.sha256 ?? ""
        }

        guard !identifier.isEmpty else {
            bannerMessage = "Cannot create \(ruleType.displayName) rule: identifier is missing on this binary."
            return
        }

        let rule = SantaRule(
            ruleType: ruleType,
            policy: policy,
            identifier: identifier,
            customMsg: policy.isBlocking ? "Blocked by North Pole Security Santa policy (\(inspection.fileName))." : "",
            comment: "Created from inspection of \(inspection.fileName)"
        )
        await saveRule(rule)
        bannerMessage = "Saved \(policy.displayName) \(ruleType.rawValue) rule for \(inspection.fileName)."
    }

    public func importRulesJSONPanel() {
        let panel = NSOpenPanel()
        panel.title = "Import Santa Rules JSON"
        panel.allowedContentTypes = [.json]
        panel.canChooseFiles = true
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                do {
                    let data = try Data(contentsOf: url)
                    let count = try await store.importRulesJSON(data)
                    await reloadFromStore()
                    bannerMessage = "Imported \(count) rule(s) from \(url.lastPathComponent)."
                } catch {
                    bannerMessage = "Failed to import JSON rules: \(error.localizedDescription)"
                }
            }
        }
    }

    public func exportRulesJSONPanel() {
        Task {
            do {
                let data = try await store.exportRulesJSON()
                saveDataWithPanel(
                    data,
                    defaultName: "santa-rules.json",
                    contentType: .json,
                    title: "Export Santa Rules JSON"
                )
            } catch {
                bannerMessage = "Failed to export rules: \(error.localizedDescription)"
            }
        }
    }

    // MARK: - FAA Policy & Profiles

    public func saveFAAPolicy(_ updated: FileAccessPolicyConfig) async {
        await store.updateFAAPolicy(updated)
        await reloadFromStore()
    }

    public func upsertWatchItem(_ item: FileAccessWatchItem) async {
        await store.upsertWatchItem(item)
        await reloadFromStore()
    }

    public func deleteWatchItem(_ item: FileAccessWatchItem) async {
        await store.deleteWatchItem(id: item.id)
        await reloadFromStore()
    }

    public func saveProfile(_ updated: SantaConfigurationProfile) async {
        await store.updateProfile(updated)
        await reloadFromStore()
    }

    public func faaPlistXMLPreview() -> String {
        guard let data = try? exporter.exportFileAccessPolicyPlist(from: faaPolicy),
              let xml = String(data: data, encoding: .utf8)
        else { return "<!-- Unable to render FileAccessPolicy.plist -->" }
        return xml
    }

    public func mobileConfigXMLPreview() -> String {
        guard let data = try? exporter.exportMobileConfig(profile: profile, faaPolicy: faaPolicy),
              let xml = String(data: data, encoding: .utf8)
        else { return "<!-- Unable to render .mobileconfig -->" }
        return xml
    }

    public func exportFAAPlistPanel() {
        do {
            let data = try exporter.exportFileAccessPolicyPlist(from: faaPolicy)
            saveDataWithPanel(
                data,
                defaultName: "FileAccessPolicy.plist",
                contentType: .propertyList,
                title: "Export Santa File Access Policy (.plist)"
            )
        } catch {
            bannerMessage = "Failed to export FAA plist: \(error.localizedDescription)"
        }
    }

    public func exportMobileConfigPanel() {
        do {
            let data = try exporter.exportMobileConfig(profile: profile, faaPolicy: faaPolicy)
            saveDataWithPanel(
                data,
                defaultName: "NorthPoleSanta.mobileconfig",
                contentType: .propertyList,
                title: "Export Santa MDM Configuration Profile (.mobileconfig)"
            )
        } catch {
            bannerMessage = "Failed to export .mobileconfig: \(error.localizedDescription)"
        }
    }

    // MARK: - Sync Actions & End-to-End Local Loopback Verification

    public func triggerLocalSantactlSync() async {
        let result = await cliBridge.triggerSync()
        if result.succeeded {
            bannerMessage = "santactl sync completed."
        } else {
            bannerMessage = result.stderr.isEmpty ? "santactl sync failed (exit \(result.exitCode))." : result.stderr
        }
        await refreshRuntimeStatus()
    }

    public func runLoopbackSyncTest() async {
        await startSyncServerIfNeeded()
        guard case .running(let port) = syncServerState else {
            bannerMessage = "Sync server is not running."
            return
        }

        let machineID = Host.current().localizedName ?? "LOCAL-MAC-TEST"
        let baseURL = "http://127.0.0.1:\(port)/api/santa"
        let session = URLSession.shared

        do {
            let preflightBody = try JSONEncoder().encode(SyncPreflightRequest(
                serialNum: "TEST-SERIAL-001",
                hostname: Host.current().localizedName ?? "Mac.local",
                osVersion: ProcessInfo.processInfo.operatingSystemVersionString,
                santaVersion: runtimeStatus.isInstalled ? runtimeStatus.santaVersion : "suite-loopback-1.0",
                primaryUser: NSUserName(),
                clientMode: profile.clientMode.syncValue
            ))
            _ = try await postJSON(url: "\(baseURL)/preflight/\(machineID)", body: preflightBody, session: session)

            let sampleEvent = SyncEventDTO(
                fileSha256: String(repeating: "a", count: 64),
                filePath: "/Applications/SampleTool.app/Contents/MacOS/SampleTool",
                fileName: "SampleTool",
                executingUser: NSUserName(),
                executionTime: Date().timeIntervalSince1970,
                decision: profile.clientMode == .lockdown ? "DENY_UNKNOWN" : "ALLOW_UNKNOWN",
                teamId: "TESTTEAM01",
                signingId: "com.example.SampleTool",
                pid: Int(ProcessInfo.processInfo.processIdentifier)
            )
            let eventBody = try JSONEncoder().encode(SyncEventUploadRequest(events: [sampleEvent]))
            _ = try await postJSON(url: "\(baseURL)/eventupload/\(machineID)", body: eventBody, session: session)

            let ruleReqBody = try JSONEncoder().encode(SyncRuleDownloadRequest(cursor: nil))
            let ruleRespData = try await postJSON(url: "\(baseURL)/ruledownload/\(machineID)", body: ruleReqBody, session: session)
            let ruleResp = try JSONDecoder().decode(SyncRuleDownloadResponse.self, from: ruleRespData)

            let postflightBody = try JSONEncoder().encode(SyncPostflightRequest(
                rulesReceived: ruleResp.rules.count,
                rulesProcessed: ruleResp.rules.count
            ))
            _ = try await postJSON(url: "\(baseURL)/postflight/\(machineID)", body: postflightBody, session: session)

            await reloadFromStore()
            bannerMessage = "Loopback 4-stage Santa sync succeeded (\(ruleResp.rules.count) rules served)."
        } catch {
            bannerMessage = "Loopback sync test failed: \(error.localizedDescription)"
        }
    }

    private func postJSON(url: String, body: Data, session: URLSession) async throws -> Data {
        guard let target = URL(string: url) else { throw URLError(.badURL) }
        var request = URLRequest(url: target)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        let (data, response) = try await session.data(for: request)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw URLError(.badServerResponse)
        }
        return data
    }

    public func copyToPasteboard(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        bannerMessage = "Copied \(label) to clipboard."
    }

    private func saveDataWithPanel(_ data: Data, defaultName: String, contentType: UTType, title: String) {
        let panel = NSSavePanel()
        panel.title = title
        panel.nameFieldStringValue = defaultName
        panel.allowedContentTypes = [contentType]
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url, options: .atomic)
                bannerMessage = "Exported \(url.lastPathComponent)."
            } catch {
                bannerMessage = "Failed to save file: \(error.localizedDescription)"
            }
        }
    }
}
