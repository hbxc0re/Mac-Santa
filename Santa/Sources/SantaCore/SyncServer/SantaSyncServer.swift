import Foundation
import Network

public enum SyncServerState: Equatable, Sendable {
    case stopped
    case starting
    case running(port: UInt16)
    case failed(String)
}

public actor SantaSyncServer {
    private let store: SantaStore
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.northpolesec.suite.syncserver")
    private var stateHandler: (@Sendable (SyncServerState) -> Void)?
    private var activityHandler: (@Sendable () -> Void)?
    private(set) public var state: SyncServerState = .stopped
    private(set) public var actualPort: UInt16 = 0

    public init(store: SantaStore) {
        self.store = store
    }

    public func setHandlers(
        onStateChange: @escaping @Sendable (SyncServerState) -> Void,
        onActivity: @escaping @Sendable () -> Void
    ) {
        self.stateHandler = onStateChange
        self.activityHandler = onActivity
    }

    public func start(port: UInt16 = 8444, bindLoopbackOnly: Bool = true) async throws -> UInt16 {
        await stop()
        updateState(.starting)

        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        if bindLoopbackOnly {
            parameters.requiredLocalEndpoint = NWEndpoint.hostPort(
                host: .ipv4(.loopback),
                port: port == 0 ? .any : NWEndpoint.Port(rawValue: port)!
            )
        }

        let nwListener: NWListener
        if bindLoopbackOnly {
            nwListener = try NWListener(using: parameters)
        } else if port == 0 {
            nwListener = try NWListener(using: parameters)
        } else {
            nwListener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: port)!)
        }

        self.listener = nwListener

        let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let resumeBox = ResumeOnceBox<UInt16>()

            nwListener.stateUpdateHandler = { [weak self] newState in
                Task {
                    await self?.handleListenerState(newState, listener: nwListener, resumeBox: resumeBox, continuation: continuation)
                }
            }

            nwListener.newConnectionHandler = { [weak self] connection in
                Task {
                    await self?.handleConnection(connection)
                }
            }

            nwListener.start(queue: self.queue)
        }

        return boundPort
    }

    public func stop() async {
        if let listener {
            listener.cancel()
            self.listener = nil
        }
        actualPort = 0
        updateState(.stopped)
    }

    private func handleListenerState(
        _ newState: NWListener.State,
        listener: NWListener,
        resumeBox: ResumeOnceBox<UInt16>,
        continuation: CheckedContinuation<UInt16, Error>
    ) {
        switch newState {
        case .ready:
            let bound = listener.port?.rawValue ?? 0
            self.actualPort = bound
            updateState(.running(port: bound))
            resumeBox.resume(returning: bound, continuation: continuation)
        case .failed(let error):
            updateState(.failed(error.localizedDescription))
            resumeBox.resume(throwing: error, continuation: continuation)
        case .cancelled:
            if actualPort == 0 {
                resumeBox.resume(throwing: CancellationError(), continuation: continuation)
            }
            updateState(.stopped)
        default:
            break
        }
    }

    private func updateState(_ newState: SyncServerState) {
        state = newState
        stateHandler?(newState)
    }

    private func handleConnection(_ connection: NWConnection) {
        connection.start(queue: queue)
        receiveHTTPRequest(on: connection, buffer: Data())
    }

    private nonisolated func receiveHTTPRequest(on connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self else {
                connection.cancel()
                return
            }

            var accumulated = buffer
            if let data {
                accumulated.append(data)
            }

            if let parsed = HTTPRequestParser.parse(accumulated) {
                Task {
                    let response = await self.route(parsed)
                    self.send(response: response, over: connection)
                }
                return
            }

            if isComplete || error != nil {
                let badRequest = HTTPResponseData.json(status: 400, statusText: "Bad Request", body: #"{"error":"malformed_http_request"}"#)
                self.send(response: badRequest, over: connection)
                return
            }

            self.receiveHTTPRequest(on: connection, buffer: accumulated)
        }
    }

    private nonisolated func send(response: HTTPResponseData, over connection: NWConnection) {
        let payload = response.serialized()
        connection.send(content: payload, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    // MARK: - Santa Sync Routing

    public func route(_ request: ParsedHTTPRequest) async -> HTTPResponseData {
        var path = request.path
        if let queryIdx = path.firstIndex(of: "?") {
            path = String(path[..<queryIdx])
        }
        if path.hasPrefix("/api/santa") {
            path = String(path.dropFirst("/api/santa".count))
            if path.isEmpty { path = "/" }
        }

        let segments = path.split(separator: "/").map(String.init)
        guard let endpoint = segments.first else {
            return HTTPResponseData.json(
                status: 200,
                statusText: "OK",
                body: #"{"service":"NorthPoleSantaSuite","protocol":"santa-sync-v1","status":"ok"}"#
            )
        }

        if request.method == "GET" && endpoint == "health" {
            return HTTPResponseData.json(
                status: 200,
                statusText: "OK",
                body: #"{"status":"ok","service":"NorthPoleSantaSuite"}"#
            )
        }

        let machineID = segments.count > 1 ? segments[1] : "unknown-machine"

        switch endpoint {
        case "preflight":
            return await handlePreflight(machineID: machineID, body: request.body)
        case "eventupload":
            return await handleEventUpload(machineID: machineID, body: request.body)
        case "ruledownload":
            return await handleRuleDownload(machineID: machineID, body: request.body)
        case "postflight":
            return await handlePostflight(machineID: machineID, body: request.body)
        default:
            await store.appendSyncLog(SyncLogEntry(
                machineID: machineID,
                stage: .error,
                statusCode: 404,
                summary: "Unknown endpoint \(request.method) \(request.path)"
            ))
            activityHandler?()
            return HTTPResponseData.json(status: 404, statusText: "Not Found", body: #"{"error":"not_found"}"#)
        }
    }

    private func handlePreflight(machineID: String, body: Data) async -> HTTPResponseData {
        let req = try? JSONDecoder().decode(SyncPreflightRequest.self, from: body)
        let profile = await store.profile()
        let cleanSync = await store.syncServerCleanSyncNext()

        let endpointRecord = ConnectedEndpoint(
            machineID: machineID,
            hostname: req?.hostname ?? machineID,
            osVersion: req?.osVersion ?? "macOS",
            santaVersion: req?.santaVersion ?? "unknown",
            clientMode: req?.clientMode ?? profile.clientMode.syncValue,
            primaryUser: req?.primaryUser ?? "unknown",
            lastSeen: Date()
        )
        await store.recordEndpoint(endpointRecord)

        let responsePayload = SyncPreflightResponse(
            clientMode: profile.clientMode.syncValue,
            syncType: cleanSync ? "clean" : "normal",
            cleanSync: cleanSync,
            fullSyncInterval: 600,
            enableBundles: profile.enableBundles,
            enableTransitiveRules: profile.enableTransitiveRules,
            batchSize: 50
        )

        await store.appendSyncLog(SyncLogEntry(
            machineID: machineID,
            stage: .preflight,
            statusCode: 200,
            summary: "Mode -> \(profile.clientMode.syncValue), host: \(endpointRecord.hostname), cleanSync: \(cleanSync)"
        ))
        activityHandler?()
        return encodeJSONResponse(responsePayload)
    }

    private func handleEventUpload(machineID: String, body: Data) async -> HTTPResponseData {
        let req = try? JSONDecoder().decode(SyncEventUploadRequest.self, from: body)
        let dtos = req?.events ?? []

        let mapped: [SantaEvent] = dtos.map { dto in
            let cert = dto.signingChain?.first
            let timestamp = dto.executionTime.map { Date(timeIntervalSince1970: $0) } ?? Date()
            return SantaEvent(
                machineID: machineID,
                fileName: dto.fileName ?? URL(fileURLWithPath: dto.filePath ?? "").lastPathComponent,
                filePath: dto.filePath ?? "",
                fileSHA256: dto.fileSha256 ?? "",
                cdHash: dto.cdhash ?? "",
                teamID: dto.teamId ?? "",
                signingID: dto.signingId ?? "",
                certificateCN: cert?.cn ?? "",
                certificateSHA256: cert?.sha256 ?? "",
                decision: dto.decision ?? "UNKNOWN",
                executingUser: dto.executingUser ?? "",
                pid: dto.pid ?? 0,
                ppid: dto.ppid ?? 0,
                quarantineURL: dto.quarantineDataUrl ?? "",
                executionTime: timestamp
            )
        }

        await store.appendEvents(mapped)
        await store.appendSyncLog(SyncLogEntry(
            machineID: machineID,
            stage: .eventUpload,
            statusCode: 200,
            summary: "Ingested \(mapped.count) execution event(s)"
        ))
        activityHandler?()
        return encodeJSONResponse(SyncEventUploadResponse())
    }

    private func handleRuleDownload(machineID: String, body: Data) async -> HTTPResponseData {
        let req = try? JSONDecoder().decode(SyncRuleDownloadRequest.self, from: body)
        let allRules = await store.enabledRulesForSync()
        let batchSize = 50
        let startIndex = Int(req?.cursor ?? "") ?? 0
        let safeStart = max(0, min(startIndex, allRules.count))
        let endIndex = min(safeStart + batchSize, allRules.count)
        let slice = allRules[safeStart..<endIndex].map { SyncRuleDTO(from: $0) }
        let nextCursor: String? = endIndex < allRules.count ? String(endIndex) : nil

        let responsePayload = SyncRuleDownloadResponse(rules: slice, cursor: nextCursor)
        await store.appendSyncLog(SyncLogEntry(
            machineID: machineID,
            stage: .ruleDownload,
            statusCode: 200,
            summary: "Served \(slice.count) rule(s) (offset \(safeStart), more: \(nextCursor != nil))"
        ))
        activityHandler?()
        return encodeJSONResponse(responsePayload)
    }

    private func handlePostflight(machineID: String, body: Data) async -> HTTPResponseData {
        let req = try? JSONDecoder().decode(SyncPostflightRequest.self, from: body)
        await store.setCleanSyncNext(false)
        await store.appendSyncLog(SyncLogEntry(
            machineID: machineID,
            stage: .postflight,
            statusCode: 200,
            summary: "Sync complete (rules processed: \(req?.rulesProcessed ?? 0))"
        ))
        activityHandler?()
        return encodeJSONResponse(SyncPostflightResponse(status: "ok"))
    }

    private func encodeJSONResponse<T: Encodable>(_ value: T) -> HTTPResponseData {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(value) else {
            return HTTPResponseData.json(status: 500, statusText: "Internal Server Error", body: #"{"error":"encode_failed"}"#)
        }
        return HTTPResponseData(status: 200, statusText: "OK", body: data)
    }
}

// MARK: - Minimal HTTP/1.1 Framing

public struct ParsedHTTPRequest: Sendable {
    public var method: String
    public var path: String
    public var headers: [String: String]
    public var body: Data

    public init(method: String, path: String, headers: [String: String] = [:], body: Data = Data()) {
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
    }
}

public struct HTTPResponseData: Sendable {
    public var status: Int
    public var statusText: String
    public var body: Data

    public static func json(status: Int, statusText: String, body: String) -> HTTPResponseData {
        HTTPResponseData(status: status, statusText: statusText, body: Data(body.utf8))
    }

    public func serialized() -> Data {
        let header = [
            "HTTP/1.1 \(status) \(statusText)",
            "Content-Type: application/json; charset=utf-8",
            "Content-Length: \(body.count)",
            "Connection: close",
            "Server: NorthPoleSantaSuite/1.0",
            "",
            ""
        ].joined(separator: "\r\n")
        var data = Data(header.utf8)
        data.append(body)
        return data
    }
}

enum HTTPRequestParser {
    static func parse(_ data: Data) -> ParsedHTTPRequest? {
        let separator = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: separator) else { return nil }
        let headerData = data[..<range.lowerBound]
        guard let headerString = String(data: headerData, encoding: .utf8) else { return nil }

        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count >= 2 else { return nil }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[key] = value
            }
        }

        let contentLength = Int(headers["content-length"] ?? "0") ?? 0
        let bodyStart = range.upperBound
        let availableBodyCount = data.count - bodyStart
        guard availableBodyCount >= contentLength else { return nil }

        let body = Data(data[bodyStart..<(bodyStart + contentLength)])
        return ParsedHTTPRequest(method: parts[0].uppercased(), path: parts[1], headers: headers, body: body)
    }
}

private final class ResumeOnceBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    func resume(returning value: T, continuation: CheckedContinuation<T, Error>) {
        lock.lock()
        defer { lock.unlock() }
        guard !resumed else { return }
        resumed = true
        continuation.resume(returning: value)
    }

    func resume(throwing error: Error, continuation: CheckedContinuation<T, Error>) {
        lock.lock()
        defer { lock.unlock() }
        guard !resumed else { return }
        resumed = true
        continuation.resume(throwing: error)
    }
}
