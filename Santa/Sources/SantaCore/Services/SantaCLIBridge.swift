import Foundation

public struct SantaCommandResult: Sendable {
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String
    public var commandLine: String

    public var succeeded: Bool { exitCode == 0 }
}

public struct SantaCLIBridge: Sendable {
    public init() {}

    public static let candidateCLIPaths = [
        "/usr/local/bin/santactl",
        "/Applications/Santa.app/Contents/MacOS/santactl",
        "/opt/homebrew/bin/santactl"
    ]

    public static let candidateAppPaths = [
        "/Applications/Santa.app"
    ]

    public func detectInstallation() -> (santactl: String?, santaApp: String?) {
        let fm = FileManager.default
        let cli = Self.candidateCLIPaths.first { fm.isExecutableFile(atPath: $0) }
        let app = Self.candidateAppPaths.first { fm.fileExists(atPath: $0) }
        return (cli, app)
    }

    public func fetchStatus() async -> SantaRuntimeStatus {
        let detected = detectInstallation()
        var status = SantaRuntimeStatus(
            isInstalled: detected.santactl != nil || detected.santaApp != nil,
            santactlPath: detected.santactl,
            santaAppPath: detected.santaApp
        )

        guard let cliPath = detected.santactl else {
            status.rawOutput = "North Pole Security Santa (santactl) was not found on this Mac. Suite running in Standalone Inspection & Sync Server mode."
            return status
        }

        if let versionRes = try? await runProcess(executable: cliPath, arguments: ["version"]),
           versionRes.succeeded {
            status.santaVersion = versionRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        if let statusRes = try? await runProcess(executable: cliPath, arguments: ["status", "--json"]) {
            status.rawOutput = statusRes.stdout.isEmpty ? statusRes.stderr : statusRes.stdout
            if statusRes.succeeded, let data = statusRes.stdout.data(using: .utf8) {
                parseStatusJSON(data, into: &status)
            }
        }

        return status
    }

    public func fetchFileInfoJSON(path: String) async -> String? {
        guard let cliPath = detectInstallation().santactl else { return nil }
        guard let result = try? await runProcess(executable: cliPath, arguments: ["fileinfo", "--json", path]),
              result.succeeded
        else { return nil }
        return result.stdout
    }

    public func triggerSync() async -> SantaCommandResult {
        guard let cliPath = detectInstallation().santactl else {
            return SantaCommandResult(
                exitCode: 127,
                stdout: "",
                stderr: "santactl is not installed on this system.",
                commandLine: "santactl sync"
            )
        }
        do {
            return try await runProcess(executable: cliPath, arguments: ["sync"])
        } catch {
            return SantaCommandResult(
                exitCode: 1,
                stdout: "",
                stderr: error.localizedDescription,
                commandLine: "\(cliPath) sync"
            )
        }
    }

    public func buildRuleCLICommand(for rule: SantaRule) -> String {
        let cli = detectInstallation().santactl ?? "/usr/local/bin/santactl"
        var args = ["sudo", cli, "rule"]

        switch rule.policy {
        case .allowlist: args.append("--allow")
        case .blocklist: args.append("--block")
        case .silentBlocklist: args.append("--silent-block")
        case .allowlistCompiler: args.append("--allow")
        case .remove: args.append("--remove")
        }

        switch rule.ruleType {
        case .binary:
            args.append("--sha256")
            args.append(rule.identifier)
        case .certificate:
            args.append("--certificate")
            args.append("--sha256")
            args.append(rule.identifier)
        case .teamID:
            args.append("--teamid")
            args.append(rule.identifier)
        case .signingID:
            args.append("--signingid")
            args.append(rule.identifier)
        case .cdHash:
            args.append("--cdhash")
            args.append(rule.identifier)
        }

        if !rule.customMsg.isEmpty && rule.policy.isBlocking {
            let escaped = rule.customMsg.replacingOccurrences(of: "\"", with: "\\\"")
            args.append("--message")
            args.append("\"\(escaped)\"")
        }

        return args.joined(separator: " ")
    }

    private func parseStatusJSON(_ data: Data, into status: inout SantaRuntimeStatus) {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }

        if let daemon = json["daemon"] as? [String: Any] {
            status.daemonRunning = true
            if let modeStr = daemon["mode"] as? String {
                status.clientMode = SantaClientMode.fromSyncString(modeStr)
            }
        }
        if let database = json["database"] as? [String: Any] {
            status.binaryRulesCount = database["binary_rules"] as? Int ?? 0
            status.certificateRulesCount = database["certificate_rules"] as? Int ?? 0
            status.teamIDRulesCount = database["teamid_rules"] as? Int ?? 0
            status.signingIDRulesCount = database["signingid_rules"] as? Int ?? 0
            status.cdHashRulesCount = database["cdhash_rules"] as? Int ?? 0
            status.eventsPendingUpload = database["events_pending_upload"] as? Int ?? 0
        }
        if let sync = json["sync"] as? [String: Any] {
            status.syncURL = sync["server"] as? String ?? ""
        }
    }

    private func runProcess(executable: String, arguments: [String]) async throws -> SantaCommandResult {
        try await withCheckedThrowingContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments

            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe

            process.terminationHandler = { proc in
                let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                let stdout = String(data: outData, encoding: .utf8) ?? ""
                let stderr = String(data: errData, encoding: .utf8) ?? ""
                let cmd = ([executable] + arguments).joined(separator: " ")
                continuation.resume(returning: SantaCommandResult(
                    exitCode: proc.terminationStatus,
                    stdout: stdout,
                    stderr: stderr,
                    commandLine: cmd
                ))
            }

            do {
                try process.run()
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}
