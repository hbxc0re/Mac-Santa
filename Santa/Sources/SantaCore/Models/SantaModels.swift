import Foundation

// MARK: - Client Operational Modes

public enum SantaClientMode: Int, Codable, CaseIterable, Identifiable, Sendable {
    case monitor = 1
    case lockdown = 2
    case standalone = 3

    public var id: Int { rawValue }

    public var displayName: String {
        switch self {
        case .monitor: return "Monitor"
        case .lockdown: return "Lockdown"
        case .standalone: return "Standalone"
        }
    }

    public var syncValue: String {
        switch self {
        case .monitor: return "MONITOR"
        case .lockdown: return "LOCKDOWN"
        case .standalone: return "STANDALONE"
        }
    }

    public var summary: String {
        switch self {
        case .monitor:
            return "Allows unruled binaries while logging telemetry for review."
        case .lockdown:
            return "Blocks all binaries unless explicitly permitted by a rule."
        case .standalone:
            return "Prompts the user locally for unruled executions."
        }
    }

    public static func fromSyncString(_ value: String) -> SantaClientMode? {
        switch value.uppercased() {
        case "MONITOR": return .monitor
        case "LOCKDOWN": return .lockdown
        case "STANDALONE": return .standalone
        default: return nil
        }
    }
}

// MARK: - Binary & Identity Rules

public enum SantaRuleType: String, Codable, CaseIterable, Identifiable, Sendable {
    case binary = "BINARY"
    case certificate = "CERTIFICATE"
    case teamID = "TEAMID"
    case signingID = "SIGNINGID"
    case cdHash = "CDHASH"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .binary: return "Binary (SHA-256)"
        case .certificate: return "Certificate (SHA-256)"
        case .teamID: return "Team ID"
        case .signingID: return "Signing ID"
        case .cdHash: return "CDHash"
        }
    }

    public var identifierPlaceholder: String {
        switch self {
        case .binary: return "64-character SHA-256 hex digest"
        case .certificate: return "64-character leaf cert SHA-256 hex digest"
        case .teamID: return "e.g. EQHXZ8M8AV"
        case .signingID: return "e.g. EQHXZ8M8AV:com.example.app"
        case .cdHash: return "40-character Code Directory Hash hex"
        }
    }
}

public enum SantaRulePolicy: String, Codable, CaseIterable, Identifiable, Sendable {
    case allowlist = "ALLOWLIST"
    case blocklist = "BLOCKLIST"
    case silentBlocklist = "SILENT_BLOCKLIST"
    case allowlistCompiler = "ALLOWLIST_COMPILER"
    case remove = "REMOVE"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .allowlist: return "Allowlist"
        case .blocklist: return "Blocklist"
        case .silentBlocklist: return "Silent Blocklist"
        case .allowlistCompiler: return "Allowlist (Compiler)"
        case .remove: return "Remove"
        }
    }

    public var isBlocking: Bool {
        self == .blocklist || self == .silentBlocklist
    }
}

public struct SantaRule: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var ruleType: SantaRuleType
    public var policy: SantaRulePolicy
    public var identifier: String
    public var customMsg: String
    public var customURL: String
    public var comment: String
    public var creationDate: Date
    public var updatedDate: Date
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        ruleType: SantaRuleType,
        policy: SantaRulePolicy,
        identifier: String,
        customMsg: String = "",
        customURL: String = "",
        comment: String = "",
        creationDate: Date = Date(),
        updatedDate: Date = Date(),
        enabled: Bool = true
    ) {
        self.id = id
        self.ruleType = ruleType
        self.policy = policy
        self.identifier = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        self.customMsg = customMsg
        self.customURL = customURL
        self.comment = comment
        self.creationDate = creationDate
        self.updatedDate = updatedDate
        self.enabled = enabled
    }
}

// MARK: - Sync Protocol DTOs (North Pole Security Santa HTTP/JSON)

public struct SyncPreflightRequest: Codable, Sendable {
    public var serialNum: String?
    public var hostname: String?
    public var osVersion: String?
    public var osBuild: String?
    public var modelIdentifier: String?
    public var santaVersion: String?
    public var primaryUser: String?
    public var clientMode: String?
    public var binaryRuleCount: Int?
    public var certificateRuleCount: Int?
    public var compilerRuleCount: Int?
    public var transitiveRuleCount: Int?
    public var teamidRuleCount: Int?
    public var signingidRuleCount: Int?
    public var cdhashRuleCount: Int?
    public var requestCleanSync: Bool?

    enum CodingKeys: String, CodingKey {
        case serialNum = "serial_num"
        case hostname
        case osVersion = "os_version"
        case osBuild = "os_build"
        case modelIdentifier = "model_identifier"
        case santaVersion = "santa_version"
        case primaryUser = "primary_user"
        case clientMode = "client_mode"
        case binaryRuleCount = "binary_rule_count"
        case certificateRuleCount = "certificate_rule_count"
        case compilerRuleCount = "compiler_rule_count"
        case transitiveRuleCount = "transitive_rule_count"
        case teamidRuleCount = "teamid_rule_count"
        case signingidRuleCount = "signingid_rule_count"
        case cdhashRuleCount = "cdhash_rule_count"
        case requestCleanSync = "request_clean_sync"
    }

    public init(
        serialNum: String? = nil,
        hostname: String? = nil,
        osVersion: String? = nil,
        osBuild: String? = nil,
        modelIdentifier: String? = nil,
        santaVersion: String? = nil,
        primaryUser: String? = nil,
        clientMode: String? = nil,
        binaryRuleCount: Int? = nil,
        certificateRuleCount: Int? = nil,
        compilerRuleCount: Int? = nil,
        transitiveRuleCount: Int? = nil,
        teamidRuleCount: Int? = nil,
        signingidRuleCount: Int? = nil,
        cdhashRuleCount: Int? = nil,
        requestCleanSync: Bool? = nil
    ) {
        self.serialNum = serialNum
        self.hostname = hostname
        self.osVersion = osVersion
        self.osBuild = osBuild
        self.modelIdentifier = modelIdentifier
        self.santaVersion = santaVersion
        self.primaryUser = primaryUser
        self.clientMode = clientMode
        self.binaryRuleCount = binaryRuleCount
        self.certificateRuleCount = certificateRuleCount
        self.compilerRuleCount = compilerRuleCount
        self.transitiveRuleCount = transitiveRuleCount
        self.teamidRuleCount = teamidRuleCount
        self.signingidRuleCount = signingidRuleCount
        self.cdhashRuleCount = cdhashRuleCount
        self.requestCleanSync = requestCleanSync
    }
}

public struct SyncPreflightResponse: Codable, Sendable {
    public var clientMode: String
    public var syncType: String
    public var cleanSync: Bool
    public var fullSyncInterval: Int
    public var fcmToken: String?
    public var enableBundles: Bool
    public var enableTransitiveRules: Bool
    public var batchSize: Int

    enum CodingKeys: String, CodingKey {
        case clientMode = "client_mode"
        case syncType = "sync_type"
        case cleanSync = "clean_sync"
        case fullSyncInterval = "full_sync_interval"
        case fcmToken = "fcm_token"
        case enableBundles = "enable_bundles"
        case enableTransitiveRules = "enable_transitive_rules"
        case batchSize = "batch_size"
    }

    public init(
        clientMode: String,
        syncType: String = "normal",
        cleanSync: Bool = false,
        fullSyncInterval: Int = 600,
        fcmToken: String? = nil,
        enableBundles: Bool = true,
        enableTransitiveRules: Bool = false,
        batchSize: Int = 50
    ) {
        self.clientMode = clientMode
        self.syncType = syncType
        self.cleanSync = cleanSync
        self.fullSyncInterval = fullSyncInterval
        self.fcmToken = fcmToken
        self.enableBundles = enableBundles
        self.enableTransitiveRules = enableTransitiveRules
        self.batchSize = batchSize
    }
}

public struct SyncRuleDTO: Codable, Sendable {
    public var ruleType: String
    public var policy: String
    public var identifier: String
    public var customMsg: String?
    public var customURL: String?
    public var creationTime: Double?

    enum CodingKeys: String, CodingKey {
        case ruleType = "rule_type"
        case policy
        case identifier
        case customMsg = "custom_msg"
        case customURL = "custom_url"
        case creationTime = "creation_time"
    }

    public init(from rule: SantaRule) {
        self.ruleType = rule.ruleType.rawValue
        self.policy = rule.policy.rawValue
        self.identifier = rule.identifier
        self.customMsg = rule.customMsg.isEmpty ? nil : rule.customMsg
        self.customURL = rule.customURL.isEmpty ? nil : rule.customURL
        self.creationTime = rule.creationDate.timeIntervalSince1970
    }
}

public struct SyncRuleDownloadRequest: Codable, Sendable {
    public var cursor: String?

    public init(cursor: String? = nil) {
        self.cursor = cursor
    }
}

public struct SyncRuleDownloadResponse: Codable, Sendable {
    public var rules: [SyncRuleDTO]
    public var cursor: String?

    public init(rules: [SyncRuleDTO], cursor: String? = nil) {
        self.rules = rules
        self.cursor = cursor
    }
}

public struct SyncEventDTO: Codable, Sendable {
    public var fileSha256: String?
    public var filePath: String?
    public var fileName: String?
    public var executingUser: String?
    public var executionTime: Double?
    public var decision: String?
    public var teamId: String?
    public var signingId: String?
    public var cdhash: String?
    public var quarantineDataUrl: String?
    public var pid: Int?
    public var ppid: Int?
    public var signingChain: [SyncSigningCertDTO]?

    enum CodingKeys: String, CodingKey {
        case fileSha256 = "file_sha256"
        case filePath = "file_path"
        case fileName = "file_name"
        case executingUser = "executing_user"
        case executionTime = "execution_time"
        case decision
        case teamId = "team_id"
        case signingId = "signing_id"
        case cdhash
        case quarantineDataUrl = "quarantine_data_url"
        case pid
        case ppid
        case signingChain = "signing_chain"
    }

    public init(
        fileSha256: String? = nil,
        filePath: String? = nil,
        fileName: String? = nil,
        executingUser: String? = nil,
        executionTime: Double? = nil,
        decision: String? = nil,
        teamId: String? = nil,
        signingId: String? = nil,
        cdhash: String? = nil,
        quarantineDataUrl: String? = nil,
        pid: Int? = nil,
        ppid: Int? = nil,
        signingChain: [SyncSigningCertDTO]? = nil
    ) {
        self.fileSha256 = fileSha256
        self.filePath = filePath
        self.fileName = fileName
        self.executingUser = executingUser
        self.executionTime = executionTime
        self.decision = decision
        self.teamId = teamId
        self.signingId = signingId
        self.cdhash = cdhash
        self.quarantineDataUrl = quarantineDataUrl
        self.pid = pid
        self.ppid = ppid
        self.signingChain = signingChain
    }
}

public struct SyncSigningCertDTO: Codable, Sendable {
    public var sha256: String?
    public var cn: String?
    public var org: String?
    public var ou: String?
    public var validFrom: Double?
    public var validUntil: Double?

    enum CodingKeys: String, CodingKey {
        case sha256
        case cn
        case org
        case ou
        case validFrom = "valid_from"
        case validUntil = "valid_until"
    }

    public init(
        sha256: String? = nil,
        cn: String? = nil,
        org: String? = nil,
        ou: String? = nil,
        validFrom: Double? = nil,
        validUntil: Double? = nil
    ) {
        self.sha256 = sha256
        self.cn = cn
        self.org = org
        self.ou = ou
        self.validFrom = validFrom
        self.validUntil = validUntil
    }
}

public struct SyncEventUploadRequest: Codable, Sendable {
    public var events: [SyncEventDTO]?

    public init(events: [SyncEventDTO]? = nil) {
        self.events = events
    }
}

public struct SyncEventUploadResponse: Codable, Sendable {
    public var eventUploadBundleBinaries: [String]

    enum CodingKeys: String, CodingKey {
        case eventUploadBundleBinaries = "event_upload_bundle_binaries"
    }

    public init(eventUploadBundleBinaries: [String] = []) {
        self.eventUploadBundleBinaries = eventUploadBundleBinaries
    }
}

public struct SyncPostflightRequest: Codable, Sendable {
    public var rulesReceived: Int?
    public var rulesProcessed: Int?

    enum CodingKeys: String, CodingKey {
        case rulesReceived = "rules_received"
        case rulesProcessed = "rules_processed"
    }

    public init(rulesReceived: Int? = nil, rulesProcessed: Int? = nil) {
        self.rulesReceived = rulesReceived
        self.rulesProcessed = rulesProcessed
    }
}

public struct SyncPostflightResponse: Codable, Sendable {
    public var status: String

    public init(status: String = "ok") {
        self.status = status
    }
}

// MARK: - Telemetry Events

public struct SantaEvent: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var machineID: String
    public var fileName: String
    public var filePath: String
    public var fileSHA256: String
    public var cdHash: String
    public var teamID: String
    public var signingID: String
    public var certificateCN: String
    public var certificateSHA256: String
    public var decision: String
    public var executingUser: String
    public var pid: Int
    public var ppid: Int
    public var quarantineURL: String
    public var executionTime: Date

    public init(
        id: UUID = UUID(),
        machineID: String,
        fileName: String,
        filePath: String,
        fileSHA256: String,
        cdHash: String = "",
        teamID: String = "",
        signingID: String = "",
        certificateCN: String = "",
        certificateSHA256: String = "",
        decision: String,
        executingUser: String = "",
        pid: Int = 0,
        ppid: Int = 0,
        quarantineURL: String = "",
        executionTime: Date = Date()
    ) {
        self.id = id
        self.machineID = machineID
        self.fileName = fileName
        self.filePath = filePath
        self.fileSHA256 = fileSHA256
        self.cdHash = cdHash
        self.teamID = teamID
        self.signingID = signingID
        self.certificateCN = certificateCN
        self.certificateSHA256 = certificateSHA256
        self.decision = decision
        self.executingUser = executingUser
        self.pid = pid
        self.ppid = ppid
        self.quarantineURL = quarantineURL
        self.executionTime = executionTime
    }
}

// MARK: - Binary Inspection

public struct CertificateDetail: Codable, Identifiable, Hashable, Sendable {
    public var id: String { sha256.isEmpty ? commonName : sha256 }
    public var commonName: String
    public var organization: String
    public var organizationalUnit: String
    public var sha256: String
    public var validFrom: Date?
    public var validUntil: Date?

    public init(
        commonName: String,
        organization: String = "",
        organizationalUnit: String = "",
        sha256: String = "",
        validFrom: Date? = nil,
        validUntil: Date? = nil
    ) {
        self.commonName = commonName
        self.organization = organization
        self.organizationalUnit = organizationalUnit
        self.sha256 = sha256
        self.validFrom = validFrom
        self.validUntil = validUntil
    }
}

public struct BinaryInspectionResult: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var inspectedAt: Date
    public var inputPath: String
    public var executablePath: String
    public var fileName: String
    public var fileSize: UInt64
    public var sha256: String
    public var cdHash: String
    public var isCodeSigned: Bool
    public var isAdHocSigned: Bool
    public var teamID: String
    public var signingID: String
    public var bundleID: String
    public var bundleName: String
    public var bundleVersion: String
    public var architectures: [String]
    public var certificates: [CertificateDetail]
    public var sourceEngine: String
    public var notes: [String]

    public var qualifiedSigningID: String {
        if !teamID.isEmpty && !signingID.isEmpty {
            return "\(teamID):\(signingID)"
        }
        return signingID
    }

    public init(
        id: UUID = UUID(),
        inspectedAt: Date = Date(),
        inputPath: String,
        executablePath: String,
        fileName: String,
        fileSize: UInt64,
        sha256: String,
        cdHash: String,
        isCodeSigned: Bool,
        isAdHocSigned: Bool,
        teamID: String,
        signingID: String,
        bundleID: String,
        bundleName: String,
        bundleVersion: String,
        architectures: [String],
        certificates: [CertificateDetail],
        sourceEngine: String,
        notes: [String] = []
    ) {
        self.id = id
        self.inspectedAt = inspectedAt
        self.inputPath = inputPath
        self.executablePath = executablePath
        self.fileName = fileName
        self.fileSize = fileSize
        self.sha256 = sha256
        self.cdHash = cdHash
        self.isCodeSigned = isCodeSigned
        self.isAdHocSigned = isAdHocSigned
        self.teamID = teamID
        self.signingID = signingID
        self.bundleID = bundleID
        self.bundleName = bundleName
        self.bundleVersion = bundleVersion
        self.architectures = architectures
        self.certificates = certificates
        self.sourceEngine = sourceEngine
        self.notes = notes
    }
}

// MARK: - File Access Authorization (FAA)

public enum FAARuleType: String, Codable, CaseIterable, Identifiable, Sendable {
    case pathsWithAllowedProcesses = "PathsWithAllowedProcesses"
    case pathsWithDeniedProcesses = "PathsWithDeniedProcesses"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .pathsWithAllowedProcesses: return "Paths With Allowed Processes"
        case .pathsWithDeniedProcesses: return "Paths With Denied Processes"
        }
    }
}

public struct WatchedPath: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var path: String
    public var isPrefix: Bool

    public init(id: UUID = UUID(), path: String, isPrefix: Bool = false) {
        self.id = id
        self.path = path
        self.isPrefix = isPrefix
    }
}

public struct WatchedProcess: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var binaryPath: String
    public var teamID: String
    public var signingID: String
    public var cdHash: String
    public var certificateSHA256: String

    public init(
        id: UUID = UUID(),
        binaryPath: String = "",
        teamID: String = "",
        signingID: String = "",
        cdHash: String = "",
        certificateSHA256: String = ""
    ) {
        self.id = id
        self.binaryPath = binaryPath
        self.teamID = teamID
        self.signingID = signingID
        self.cdHash = cdHash
        self.certificateSHA256 = certificateSHA256
    }

    public var summaryLabel: String {
        if !signingID.isEmpty { return "SigningID: \(signingID)" }
        if !teamID.isEmpty { return "TeamID: \(teamID)" }
        if !binaryPath.isEmpty { return "Path: \(binaryPath)" }
        if !cdHash.isEmpty { return "CDHash: \(cdHash)" }
        if !certificateSHA256.isEmpty { return "Cert: \(certificateSHA256.prefix(12))…" }
        return "Empty Process Matcher"
    }
}

public struct WatchItemOptions: Codable, Hashable, Sendable {
    public var ruleType: FAARuleType
    public var auditOnly: Bool
    public var allowReadAccess: Bool
    public var blockMessage: String
    public var enableSilentMode: Bool
    public var enableSilentTTYMode: Bool

    public init(
        ruleType: FAARuleType = .pathsWithAllowedProcesses,
        auditOnly: Bool = true,
        allowReadAccess: Bool = false,
        blockMessage: String = "",
        enableSilentMode: Bool = false,
        enableSilentTTYMode: Bool = false
    ) {
        self.ruleType = ruleType
        self.auditOnly = auditOnly
        self.allowReadAccess = allowReadAccess
        self.blockMessage = blockMessage
        self.enableSilentMode = enableSilentMode
        self.enableSilentTTYMode = enableSilentTTYMode
    }
}

public struct FileAccessWatchItem: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var paths: [WatchedPath]
    public var options: WatchItemOptions
    public var processes: [WatchedProcess]
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        paths: [WatchedPath] = [],
        options: WatchItemOptions = WatchItemOptions(),
        processes: [WatchedProcess] = [],
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.paths = paths
        self.options = options
        self.processes = processes
        self.enabled = enabled
    }
}

public struct FileAccessPolicyConfig: Codable, Hashable, Sendable {
    public var version: String
    public var eventDetailURL: String
    public var watchItems: [FileAccessWatchItem]

    public init(
        version: String = "v0.1",
        eventDetailURL: String = "https://localhost:8444/faa/%rule_name%",
        watchItems: [FileAccessWatchItem] = []
    ) {
        self.version = version
        self.eventDetailURL = eventDetailURL
        self.watchItems = watchItems
    }
}

// MARK: - MDM Profile & Removable Media

public enum RemovableMediaAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case allow = "Allow"
    case block = "Block"
    case remount = "Remount"

    public var id: String { rawValue }
}

public struct SantaConfigurationProfile: Codable, Hashable, Sendable {
    public var organizationName: String
    public var profileDisplayName: String
    public var profileIdentifier: String
    public var clientMode: SantaClientMode
    public var syncBaseURL: String
    public var enableBundles: Bool
    public var enableTransitiveRules: Bool
    public var failClosed: Bool
    public var removableMediaAction: RemovableMediaAction
    public var removableMediaRemountFlags: [String]
    public var eventDetailURL: String
    public var eventDetailText: String
    public var includeInlineFAA: Bool
    public var externalFAAPlistPath: String

    public init(
        organizationName: String = "North Pole Security Local Suite",
        profileDisplayName: String = "Santa Endpoint Security Policy",
        profileIdentifier: String = "com.northpolesec.santa.profile",
        clientMode: SantaClientMode = .monitor,
        syncBaseURL: String = "http://127.0.0.1:8444/api/santa",
        enableBundles: Bool = true,
        enableTransitiveRules: Bool = false,
        failClosed: Bool = false,
        removableMediaAction: RemovableMediaAction = .allow,
        removableMediaRemountFlags: [String] = ["rdonly", "noexec"],
        eventDetailURL: String = "",
        eventDetailText: String = "More Info",
        includeInlineFAA: Bool = true,
        externalFAAPlistPath: String = "/Library/Application Support/NorthPole/FileAccessPolicy.plist"
    ) {
        self.organizationName = organizationName
        self.profileDisplayName = profileDisplayName
        self.profileIdentifier = profileIdentifier
        self.clientMode = clientMode
        self.syncBaseURL = syncBaseURL
        self.enableBundles = enableBundles
        self.enableTransitiveRules = enableTransitiveRules
        self.failClosed = failClosed
        self.removableMediaAction = removableMediaAction
        self.removableMediaRemountFlags = removableMediaRemountFlags
        self.eventDetailURL = eventDetailURL
        self.eventDetailText = eventDetailText
        self.includeInlineFAA = includeInlineFAA
        self.externalFAAPlistPath = externalFAAPlistPath
    }
}

// MARK: - Runtime & Sync Telemetry

public struct SantaRuntimeStatus: Equatable, Sendable {
    public var isInstalled: Bool
    public var santactlPath: String?
    public var santaAppPath: String?
    public var daemonRunning: Bool
    public var santaVersion: String
    public var clientMode: SantaClientMode?
    public var syncURL: String
    public var binaryRulesCount: Int
    public var certificateRulesCount: Int
    public var teamIDRulesCount: Int
    public var signingIDRulesCount: Int
    public var cdHashRulesCount: Int
    public var eventsPendingUpload: Int
    public var rawOutput: String
    public var lastChecked: Date

    public init(
        isInstalled: Bool = false,
        santactlPath: String? = nil,
        santaAppPath: String? = nil,
        daemonRunning: Bool = false,
        santaVersion: String = "Not Installed",
        clientMode: SantaClientMode? = nil,
        syncURL: String = "",
        binaryRulesCount: Int = 0,
        certificateRulesCount: Int = 0,
        teamIDRulesCount: Int = 0,
        signingIDRulesCount: Int = 0,
        cdHashRulesCount: Int = 0,
        eventsPendingUpload: Int = 0,
        rawOutput: String = "",
        lastChecked: Date = Date()
    ) {
        self.isInstalled = isInstalled
        self.santactlPath = santactlPath
        self.santaAppPath = santaAppPath
        self.daemonRunning = daemonRunning
        self.santaVersion = santaVersion
        self.clientMode = clientMode
        self.syncURL = syncURL
        self.binaryRulesCount = binaryRulesCount
        self.certificateRulesCount = certificateRulesCount
        self.teamIDRulesCount = teamIDRulesCount
        self.signingIDRulesCount = signingIDRulesCount
        self.cdHashRulesCount = cdHashRulesCount
        self.eventsPendingUpload = eventsPendingUpload
        self.rawOutput = rawOutput
        self.lastChecked = lastChecked
    }
}

public enum SyncStage: String, Codable, Sendable {
    case health = "Health"
    case preflight = "Preflight"
    case eventUpload = "EventUpload"
    case ruleDownload = "RuleDownload"
    case postflight = "Postflight"
    case error = "Error"
}

public struct SyncLogEntry: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var timestamp: Date
    public var machineID: String
    public var stage: SyncStage
    public var statusCode: Int
    public var summary: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        machineID: String,
        stage: SyncStage,
        statusCode: Int,
        summary: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.machineID = machineID
        self.stage = stage
        self.statusCode = statusCode
        self.summary = summary
    }
}

public struct ConnectedEndpoint: Codable, Identifiable, Hashable, Sendable {
    public var id: String { machineID }
    public var machineID: String
    public var hostname: String
    public var osVersion: String
    public var santaVersion: String
    public var clientMode: String
    public var primaryUser: String
    public var lastSeen: Date

    public init(
        machineID: String,
        hostname: String,
        osVersion: String,
        santaVersion: String,
        clientMode: String,
        primaryUser: String,
        lastSeen: Date = Date()
    ) {
        self.machineID = machineID
        self.hostname = hostname
        self.osVersion = osVersion
        self.santaVersion = santaVersion
        self.clientMode = clientMode
        self.primaryUser = primaryUser
        self.lastSeen = lastSeen
    }
}
