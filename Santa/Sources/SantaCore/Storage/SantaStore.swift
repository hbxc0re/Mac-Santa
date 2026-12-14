import Foundation

public struct SantaStoreSnapshot: Codable, Sendable {
    public var rules: [SantaRule]
    public var events: [SantaEvent]
    public var faaPolicy: FileAccessPolicyConfig
    public var profile: SantaConfigurationProfile
    public var syncServerPort: UInt16
    public var syncServerCleanSyncNext: Bool
    public var endpoints: [ConnectedEndpoint]
    public var syncLogs: [SyncLogEntry]

    public init(
        rules: [SantaRule] = SantaStore.defaultRules(),
        events: [SantaEvent] = [],
        faaPolicy: FileAccessPolicyConfig = SantaStore.defaultFAAPolicy(),
        profile: SantaConfigurationProfile = SantaConfigurationProfile(),
        syncServerPort: UInt16 = 8444,
        syncServerCleanSyncNext: Bool = false,
        endpoints: [ConnectedEndpoint] = [],
        syncLogs: [SyncLogEntry] = []
    ) {
        self.rules = rules
        self.events = events
        self.faaPolicy = faaPolicy
        self.profile = profile
        self.syncServerPort = syncServerPort
        self.syncServerCleanSyncNext = syncServerCleanSyncNext
        self.endpoints = endpoints
        self.syncLogs = syncLogs
    }
}

public actor SantaStore {
    public let storageURL: URL
    private var snapshot: SantaStoreSnapshot

    public init(storageURL: URL? = nil) {
        let resolvedURL: URL
        if let storageURL {
            resolvedURL = storageURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSTemporaryDirectory())
            resolvedURL = appSupport
                .appendingPathComponent("NorthPoleSantaSuite", isDirectory: true)
                .appendingPathComponent("state.json", isDirectory: false)
        }
        self.storageURL = resolvedURL
        self.snapshot = Self.loadSnapshot(from: resolvedURL) ?? SantaStoreSnapshot()
    }

    // MARK: - Snapshot Accessors

    public func currentSnapshot() -> SantaStoreSnapshot {
        snapshot
    }

    public func rules() -> [SantaRule] {
        snapshot.rules
    }

    public func enabledRulesForSync() -> [SantaRule] {
        snapshot.rules.filter(\.enabled)
    }

    public func events() -> [SantaEvent] {
        snapshot.events
    }

    public func faaPolicy() -> FileAccessPolicyConfig {
        snapshot.faaPolicy
    }

    public func profile() -> SantaConfigurationProfile {
        snapshot.profile
    }

    public func syncServerPort() -> UInt16 {
        snapshot.syncServerPort
    }

    public func syncServerCleanSyncNext() -> Bool {
        snapshot.syncServerCleanSyncNext
    }

    public func endpoints() -> [ConnectedEndpoint] {
        snapshot.endpoints
    }

    public func syncLogs() -> [SyncLogEntry] {
        snapshot.syncLogs
    }

    // MARK: - Mutations

    public func upsertRule(_ rule: SantaRule) {
        var updated = rule
        updated.updatedDate = Date()
        if let index = snapshot.rules.firstIndex(where: {
            $0.id == rule.id || ($0.ruleType == rule.ruleType && $0.identifier.caseInsensitiveCompare(rule.identifier) == .orderedSame)
        }) {
            updated.id = snapshot.rules[index].id
            updated.creationDate = snapshot.rules[index].creationDate
            snapshot.rules[index] = updated
        } else {
            snapshot.rules.insert(updated, at: 0)
        }
        persist()
    }

    public func deleteRule(id: UUID) {
        snapshot.rules.removeAll { $0.id == id }
        persist()
    }

    public func importRulesJSON(_ data: Data) throws -> Int {
        let decoder = JSONDecoder()
        let dtos: [SyncRuleDTO]
        if let wrapped = try? decoder.decode(SyncRuleDownloadResponse.self, from: data) {
            dtos = wrapped.rules
        } else {
            dtos = try decoder.decode([SyncRuleDTO].self, from: data)
        }

        var count = 0
        for dto in dtos {
            guard let ruleType = SantaRuleType(rawValue: dto.ruleType.uppercased()),
                  let policy = SantaRulePolicy(rawValue: dto.policy.uppercased())
            else { continue }
            let rule = SantaRule(
                ruleType: ruleType,
                policy: policy,
                identifier: dto.identifier,
                customMsg: dto.customMsg ?? "",
                customURL: dto.customURL ?? "",
                comment: "Imported JSON rule"
            )
            upsertRule(rule)
            count += 1
        }
        return count
    }

    public func exportRulesJSON() throws -> Data {
        let payload = SyncRuleDownloadResponse(
            rules: snapshot.rules.filter(\.enabled).map { SyncRuleDTO(from: $0) }
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(payload)
    }

    public func appendEvents(_ newEvents: [SantaEvent]) {
        guard !newEvents.isEmpty else { return }
        snapshot.events.insert(contentsOf: newEvents, at: 0)
        if snapshot.events.count > 2000 {
            snapshot.events = Array(snapshot.events.prefix(2000))
        }
        persist()
    }

    public func clearEvents() {
        snapshot.events.removeAll()
        persist()
    }

    public func updateFAAPolicy(_ policy: FileAccessPolicyConfig) {
        snapshot.faaPolicy = policy
        persist()
    }

    public func upsertWatchItem(_ item: FileAccessWatchItem) {
        if let idx = snapshot.faaPolicy.watchItems.firstIndex(where: { $0.id == item.id }) {
            snapshot.faaPolicy.watchItems[idx] = item
        } else {
            snapshot.faaPolicy.watchItems.append(item)
        }
        persist()
    }

    public func deleteWatchItem(id: UUID) {
        snapshot.faaPolicy.watchItems.removeAll { $0.id == id }
        persist()
    }

    public func updateProfile(_ profile: SantaConfigurationProfile) {
        snapshot.profile = profile
        persist()
    }

    public func setClientMode(_ mode: SantaClientMode) {
        snapshot.profile.clientMode = mode
        persist()
    }

    public func setSyncServerPort(_ port: UInt16) {
        snapshot.syncServerPort = port
        snapshot.profile.syncBaseURL = "http://127.0.0.1:\(port)/api/santa"
        persist()
    }

    public func setCleanSyncNext(_ clean: Bool) {
        snapshot.syncServerCleanSyncNext = clean
        persist()
    }

    public func recordEndpoint(_ endpoint: ConnectedEndpoint) {
        if let idx = snapshot.endpoints.firstIndex(where: { $0.machineID == endpoint.machineID }) {
            snapshot.endpoints[idx] = endpoint
        } else {
            snapshot.endpoints.insert(endpoint, at: 0)
        }
        persist()
    }

    public func appendSyncLog(_ entry: SyncLogEntry) {
        snapshot.syncLogs.insert(entry, at: 0)
        if snapshot.syncLogs.count > 500 {
            snapshot.syncLogs = Array(snapshot.syncLogs.prefix(500))
        }
        persist()
    }

    public func clearSyncLogs() {
        snapshot.syncLogs.removeAll()
        persist()
    }

    // MARK: - Persistence & Defaults

    private func persist() {
        do {
            let folder = storageURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(snapshot)
            try data.write(to: storageURL, options: .atomic)
        } catch {
            // Non-fatal persistence failure; state remains in memory.
        }
    }

    private static func loadSnapshot(from url: URL) -> SantaStoreSnapshot? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(SantaStoreSnapshot.self, from: data)
    }

    public static func defaultRules() -> [SantaRule] {
        [
            SantaRule(
                ruleType: .teamID,
                policy: .allowlist,
                identifier: "EQHXZ8M8AV",
                comment: "Google LLC signed binaries (example TeamID rule)"
            ),
            SantaRule(
                ruleType: .signingID,
                policy: .allowlist,
                identifier: "platform:com.apple.Terminal",
                comment: "Apple macOS Terminal platform binary"
            )
        ]
    }

    public static func defaultFAAPolicy() -> FileAccessPolicyConfig {
        FileAccessPolicyConfig(
            version: "v0.1",
            eventDetailURL: "http://127.0.0.1:8444/faa/%rule_name%",
            watchItems: [
                FileAccessWatchItem(
                    name: "SSHPrivateKeys",
                    paths: [
                        WatchedPath(path: "/Users/*/.ssh/id_*", isPrefix: false),
                        WatchedPath(path: "/Users/*/.ssh/config", isPrefix: false)
                    ],
                    options: WatchItemOptions(
                        ruleType: .pathsWithAllowedProcesses,
                        auditOnly: true,
                        allowReadAccess: false,
                        blockMessage: "Access to SSH keys is restricted to authorized tools."
                    ),
                    processes: [
                        WatchedProcess(signingID: "com.apple.ssh"),
                        WatchedProcess(signingID: "com.apple.ssh-agent")
                    ]
                ),
                FileAccessWatchItem(
                    name: "ChromeCookies",
                    paths: [
                        WatchedPath(
                            path: "/Users/*/Library/Application Support/Google/Chrome/*/Cookies",
                            isPrefix: false
                        )
                    ],
                    options: WatchItemOptions(
                        ruleType: .pathsWithAllowedProcesses,
                        auditOnly: true,
                        allowReadAccess: false,
                        blockMessage: "Browser cookie store access is monitored by North Pole Santa FAA."
                    ),
                    processes: [
                        WatchedProcess(teamID: "EQHXZ8M8AV", signingID: "com.google.Chrome")
                    ]
                )
            ]
        )
    }
}
