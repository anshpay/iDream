import Combine
import Foundation
import Network
import Security
import UIKit

/// Local USB-only HTTP/1.1 CI worker bound strictly to 127.0.0.1:2727.
/// Reached from a Linux/macOS host over USB via `iproxy -s 127.0.0.1 2727:2727`.
/// Requires explicit opt-in (Settings toggle or USB-AFC `Documents/CI/.enabled`)
/// and authenticates `POST /run` with a per-device Bearer token in `Documents/CI/.token`.
final class CIWorker: ObservableObject {
    static let shared = CIWorker()
    static let port: UInt16 = 2727
    static let enabledKey = "ciWorkerEnabled"

    @Published private(set) var isListening = false

    private let queue = DispatchQueue(label: "com.henge.ci-worker", qos: .userInitiated)
    private let execQueue = DispatchQueue(label: "com.henge.ci-exec", qos: .userInitiated)
    private let startTime = CFAbsoluteTimeGetCurrent()
    private static let maxRequestBytes = 8 * 1024 * 1024
    private static let maxOutputBytes = 4 * 1024 * 1024
    private static let readTimeoutSec: TimeInterval = 15.0
    private static let defaultExecTimeoutSec: Int32 = 300
    private static let maxExecTimeoutSec: Int32 = 1800

    private var listener: NWListener?
    private var started = false
    private var shouldRun = false
    private var authToken: String = ""

    private var docsURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    private var ciRootURL: URL {
        docsURL.appendingPathComponent("CI", isDirectory: true)
    }

    private var enabledMarkerURL: URL {
        ciRootURL.appendingPathComponent(".enabled")
    }

    private var tokenFileURL: URL {
        ciRootURL.appendingPathComponent(".token")
    }

    var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: Self.enabledKey) ||
            FileManager.default.fileExists(atPath: enabledMarkerURL.path)
    }

    func setEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: Self.enabledKey)
        if enabled {
            try? FileManager.default.createDirectory(at: ciRootURL, withIntermediateDirectories: true)
            if !FileManager.default.fileExists(atPath: enabledMarkerURL.path) {
                try? Data("1\n".utf8).write(to: enabledMarkerURL, options: .atomic)
            }
            startIfEnabled()
        } else {
            try? FileManager.default.removeItem(at: enabledMarkerURL)
            stop()
        }
    }

    func startIfEnabled() {
        guard isEnabled else {
            queue.async {
                if self.started || self.shouldRun {
                    self.stop()
                }
            }
            return
        }
        start()
    }

    private func pruneStaleCIFiles() {
        let fm = FileManager.default
        let cutoff = Date().addingTimeInterval(-24 * 3600)
        let workDir = ciRootURL.appendingPathComponent("work", isDirectory: true)
        if let items = try? fm.contentsOfDirectory(at: workDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in items {
                if let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
                   mtime < cutoff {
                    try? fm.removeItem(at: url)
                }
            }
        }
        let binDir = ciRootURL.appendingPathComponent("bin", isDirectory: true)
        if let items = try? fm.contentsOfDirectory(at: binDir, includingPropertiesForKeys: [.contentModificationDateKey]),
           items.count > 24 {
            let sorted = items.sorted {
                let a = (try? $0.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
                let b = (try? $1.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
                return a > b
            }
            for old in sorted.dropFirst(24) {
                try? fm.removeItem(at: old)
            }
        }
    }

    func start() {
        queue.async {
            self.shouldRun = true
            guard !self.started else { return }
            self.started = true
            self.authToken = self.loadOrCreateAuthToken()
            self.pruneStaleCIFiles()
            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = true
            }
            do {
                let params = NWParameters.tcp
                params.requiredLocalEndpoint = NWEndpoint.hostPort(
                    host: .ipv4(.loopback),
                    port: NWEndpoint.Port(rawValue: Self.port)!
                )
                let listener = try NWListener(using: params)
                listener.stateUpdateHandler = { [weak self, weak listener] state in
                    guard let self, let listener, self.listener === listener else { return }
                    switch state {
                    case .ready:
                        HengeLog.log("ci", "CI worker listening on 127.0.0.1:\(Self.port)")
                        DispatchQueue.main.async { self.isListening = true }
                    case .failed(let err):
                        HengeLog.log("ci", "CI worker listener failed: \(err)")
                        listener.cancel()
                        self.listener = nil
                        self.started = false
                        DispatchQueue.main.async { self.isListening = false }
                        if self.shouldRun {
                            self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                                guard let self, self.shouldRun, !self.started else { return }
                                self.start()
                            }
                        }
                    case .cancelled:
                        self.listener = nil
                        self.started = false
                        DispatchQueue.main.async { self.isListening = false }
                    default:
                        break
                    }
                }
                listener.newConnectionHandler = { [weak self] conn in
                    self?.handle(conn)
                }
                listener.start(queue: self.queue)
                self.listener = listener
            } catch {
                HengeLog.log("ci", "CI worker failed to start: \(error)")
                self.started = false
                DispatchQueue.main.async { self.isListening = false }
            }
        }
    }

    func stop() {
        queue.async {
            let wasActive = self.started || self.shouldRun || self.listener != nil
            self.shouldRun = false
            self.listener?.cancel()
            self.listener = nil
            self.started = false
            if wasActive {
                DispatchQueue.main.async {
                    UIApplication.shared.isIdleTimerDisabled = false
                    self.isListening = false
                }
            }
        }
    }

    private func loadOrCreateAuthToken() -> String {
        let fm = FileManager.default
        try? fm.createDirectory(at: ciRootURL, withIntermediateDirectories: true)
        if let existing = try? String(contentsOf: tokenFileURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           existing.count >= 32 {
            return existing
        }
        var bytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let token: String
        if rc == errSecSuccess {
            token = bytes.map { String(format: "%02x", $0) }.joined()
        } else {
            token = UUID().uuidString.replacingOccurrences(of: "-", with: "") +
                UUID().uuidString.replacingOccurrences(of: "-", with: "")
        }
        do {
            try Data((token + "\n").utf8).write(to: tokenFileURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tokenFileURL.path)
        } catch {
            HengeLog.log("ci", "CI worker failed to persist token: \(error)")
        }
        return token
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        guard ab.count == bb.count, !ab.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }

    private func isAuthorized(_ headers: [String: String]) -> Bool {
        guard !authToken.isEmpty, let raw = headers["authorization"] else { return false }
        let prefix = "Bearer "
        guard raw.count > prefix.count, raw.lowercased().hasPrefix("bearer ") else { return false }
        let provided = String(raw.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
        return constantTimeEquals(provided, authToken)
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        var buffer = Data()
        var sentContinue = false
        var finished = false

        let timeoutWork = DispatchWorkItem { [weak self] in
            guard !finished else { return }
            finished = true
            self?.sendJSON(408, ["ok": false, "error": "Request read timeout"], on: conn)
        }
        queue.asyncAfter(deadline: .now() + Self.readTimeoutSec, execute: timeoutWork)

        func receiveMore() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
                guard let self, !finished else { return }
                if let data, !data.isEmpty { buffer.append(data) }
                if buffer.count > Self.maxRequestBytes + 65536 {
                    finished = true
                    timeoutWork.cancel()
                    self.sendJSON(413, ["ok": false, "error": "Request too large"], on: conn)
                    return
                }
                switch self.parseHTTP(buffer) {
                case .valid(let req):
                    finished = true
                    timeoutWork.cancel()
                    self.dispatch(req, on: conn)
                    return
                case .invalid(let status, let msg):
                    finished = true
                    timeoutWork.cancel()
                    self.sendJSON(status, ["ok": false, "error": msg], on: conn)
                    return
                case .incomplete(let needsContinue):
                    if needsContinue && !sentContinue {
                        sentContinue = true
                        conn.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8), completion: .idempotent)
                    }
                }
                if isComplete || error != nil {
                    finished = true
                    timeoutWork.cancel()
                    conn.cancel()
                    return
                }
                receiveMore()
            }
        }
        receiveMore()
    }

    private struct HTTPRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let body: Data
    }

    private enum ParseResult {
        case incomplete(needsContinue: Bool)
        case valid(HTTPRequest)
        case invalid(Int, String)
    }

    private func parseHTTP(_ data: Data) -> ParseResult {
        guard let sep = data.range(of: Data("\r\n\r\n".utf8)) else {
            if data.count > 65536 { return .invalid(431, "Headers too large") }
            return .incomplete(needsContinue: false)
        }
        let headerData = data[..<sep.lowerBound]
        guard let headerStr = String(data: headerData, encoding: .utf8) else {
            return .invalid(400, "Malformed HTTP headers")
        }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return .invalid(400, "Empty request line") }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return .invalid(400, "Malformed request line") }
        let method = String(parts[0])
        let path = String(parts[1])

        var headers: [String: String] = [:]
        var contentLength = 0
        var sawContentLength = false
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if key == "content-length" {
                if sawContentLength {
                    return .invalid(400, "Duplicate Content-Length header")
                }
                sawContentLength = true
            }
            headers[key] = val
        }
        if headers["origin"] != nil {
            return .invalid(403, "Cross-origin requests are forbidden")
        }
        if let te = headers["transfer-encoding"], te.lowercased().contains("chunked") {
            return .invalid(501, "Chunked transfer encoding is not supported")
        }
        if let clStr = headers["content-length"] {
            guard let parsed = Int(clStr), parsed >= 0 else {
                return .invalid(400, "Invalid Content-Length")
            }
            if parsed > Self.maxRequestBytes {
                return .invalid(413, "Request too large")
            }
            contentLength = parsed
        }
        let bodyStart = sep.upperBound
        let needsContinue = (headers["expect"]?.lowercased().contains("100-continue") == true) &&
            (data.count < bodyStart + contentLength)
        if data.count < bodyStart + contentLength {
            return .incomplete(needsContinue: needsContinue)
        }
        let body = data.subdata(in: bodyStart..<(bodyStart + contentLength))
        return .valid(HTTPRequest(method: method, path: path, headers: headers, body: body))
    }

    private func sendJSON(_ status: Int, _ obj: [String: Any], on conn: NWConnection) {
        let body = (try? JSONSerialization.data(withJSONObject: obj, options: [])) ?? Data("{}".utf8)
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 400: reason = "Bad Request"
        case 401: reason = "Unauthorized"
        case 403: reason = "Forbidden"
        case 404: reason = "Not Found"
        case 408: reason = "Request Timeout"
        case 413: reason = "Payload Too Large"
        case 415: reason = "Unsupported Media Type"
        case 431: reason = "Request Header Fields Too Large"
        case 500: reason = "Internal Server Error"
        case 501: reason = "Not Implemented"
        case 503: reason = "Service Unavailable"
        case 504: reason = "Gateway Timeout"
        default: reason = "Error"
        }
        let header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var resp = Data(header.utf8)
        resp.append(body)
        conn.send(content: resp, completion: .contentProcessed { _ in conn.cancel() })
    }

    private func canonicalizePath(_ rawPath: String) -> String? {
        guard !rawPath.isEmpty, !rawPath.contains("\0") else { return nil }
        let fm = FileManager.default
        let standardized = URL(fileURLWithPath: rawPath).standardizedFileURL
        if fm.fileExists(atPath: standardized.path) {
            return standardized.resolvingSymlinksInPath().path
        }
        // Resolve deepest existing ancestor to catch symlink escapes even for not-yet-created paths.
        var tail: [String] = []
        var cur = standardized
        while !fm.fileExists(atPath: cur.path) {
            let parent = cur.deletingLastPathComponent()
            if parent.path == cur.path { break }
            tail.append(cur.lastPathComponent)
            cur = parent
        }
        var resolved = cur.resolvingSymlinksInPath()
        for comp in tail.reversed() {
            if comp == ".." || comp == "." { return nil }
            resolved.appendPathComponent(comp)
        }
        return resolved.standardizedFileURL.path
    }

    private func isWithin(_ path: String, root: String) -> Bool {
        path == root || path.hasPrefix(root + "/")
    }

    private func resolveContainedPath(_ raw: String, allowedRoots: [String]) -> String? {
        guard !raw.isEmpty, !raw.contains("\0") else { return nil }
        let docs = docsURL.path
        let ciRoot = ciRootURL.path
        let candidate: String
        if raw == "/Documents" {
            candidate = docs
        } else if raw.hasPrefix("/Documents/") {
            candidate = docs + "/" + String(raw.dropFirst("/Documents/".count))
        } else if raw.hasPrefix("/") {
            candidate = raw
        } else {
            candidate = ciRoot + "/" + raw
        }
        guard let canonical = canonicalizePath(candidate),
              let tokenCanonical = canonicalizePath(tokenFileURL.path) else { return nil }
        if canonical == tokenCanonical { return nil }
        for root in allowedRoots {
            if isWithin(canonical, root: root) {
                return canonical
            }
        }
        return nil
    }

    private func readBoundedFile(_ url: URL) -> (data: Data, totalBytes: Int, truncated: Bool) {
        let total = ((try? FileManager.default.attributesOfItem(atPath: url.path)[.size]) as? NSNumber)?.intValue ?? 0
        guard total > 0, let fh = try? FileHandle(forReadingFrom: url) else {
            return (Data(), total, false)
        }
        defer { try? fh.close() }
        let chunk = (try? fh.read(upToCount: Self.maxOutputBytes)) ?? Data()
        return (chunk, total, total > Self.maxOutputBytes)
    }

    private func dispatch(_ req: HTTPRequest, on conn: NWConnection) {
        let route = req.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? req.path
        if req.method == "GET" && route == "/health" {
            let jitUsed = Int(henge_tl_ci_jit_used())
            let jitTotal = Int(henge_tl_ci_jit_total())
            let jitReady = jitTotal > 0 && (JITBootstrap.prewarmed || JITBootstrap.isLive)
            let wedged = henge_tl_ci_wedged() != 0
            let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? ""
            let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
            var payload: [String: Any] = [
                "ok": !wedged,
                "wedged": wedged,
                "auth_required": true,
                "device": HengeLog.deviceModel,
                "version": version,
                "build": build,
                "uptime_sec": Int(CFAbsoluteTimeGetCurrent() - startTime),
                "jit_ready": jitReady,
                "jit_used_bytes": jitUsed,
                "jit_total_bytes": jitTotal,
                "jit_remaining_bytes": max(0, jitTotal - jitUsed),
                "jobs_run": Int(henge_tl_ci_jobs_run()),
                "in_flight": henge_tl_ci_in_flight() != 0
            ]
            if isAuthorized(req.headers) {
                payload["documents"] = docsURL.path
            }
            sendJSON(wedged ? 503 : 200, payload, on: conn)
            return
        }
        if req.method == "POST" && route == "/run" {
            guard isAuthorized(req.headers) else {
                sendJSON(401, ["ok": false, "error": "Unauthorized: missing or invalid Bearer token"], on: conn)
                return
            }
            let ct = req.headers["content-type"]?.lowercased() ?? ""
            guard ct.hasPrefix("application/json") else {
                sendJSON(415, ["ok": false, "error": "Content-Type must be application/json"], on: conn)
                return
            }
            if henge_tl_ci_wedged() != 0 {
                sendJSON(503, ["ok": false, "wedged": true, "error": "CI worker wedged after a timed-out job; relaunch iDream"], on: conn)
                return
            }
            if henge_tl_ci_jit_total() == 0 || !(JITBootstrap.prewarmed || JITBootstrap.isLive) {
                sendJSON(503, ["ok": false, "error": "JIT prewarm not ready yet"], on: conn)
                return
            }
            guard let json = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let rawPath = json["path"] as? String, !rawPath.isEmpty else {
                sendJSON(400, ["ok": false, "error": "Missing 'path' in JSON body"], on: conn)
                return
            }

            try? FileManager.default.createDirectory(at: ciRootURL, withIntermediateDirectories: true)
            guard let ciRoot = canonicalizePath(ciRootURL.path),
                  let macAppsRoot = canonicalizePath(docsURL.appendingPathComponent("Mac Apps").path) else {
                sendJSON(500, ["ok": false, "error": "Failed to resolve sandbox roots"], on: conn)
                return
            }
            guard let binPath = resolveContainedPath(rawPath, allowedRoots: [ciRoot, macAppsRoot]) else {
                sendJSON(403, ["ok": false, "error": "Binary path must reside inside Documents/CI or Documents/Mac Apps"], on: conn)
                return
            }

            let rawCwd = (json["cwd"] as? String) ?? "/Documents/CI/work"
            guard let cwdPath = resolveContainedPath(rawCwd, allowedRoots: [ciRoot]) else {
                sendJSON(403, ["ok": false, "error": "Working directory must reside inside Documents/CI"], on: conn)
                return
            }

            let rawArgs = (json["args"] as? [String]) ?? []
            var extraArgs: [String] = []
            extraArgs.reserveCapacity(rawArgs.count)
            for arg in rawArgs {
                if arg == "/Documents" || arg.hasPrefix("/Documents/") {
                    guard let resolved = resolveContainedPath(arg, allowedRoots: [ciRoot, macAppsRoot]) else {
                        sendJSON(403, ["ok": false, "error": "Argument path escapes Documents/CI or Documents/Mac Apps"], on: conn)
                        return
                    }
                    extraArgs.append(resolved)
                } else {
                    extraArgs.append(arg)
                }
            }

            let envMap = (json["env"] as? [String: String]) ?? [:]
            let stdinB64 = json["stdin_b64"] as? String
            let stdinStr = json["stdin"] as? String
            let rawStdinPath = json["stdin_path"] as? String
            var resolvedStdinPath = ""
            if let rawStdinPath, !rawStdinPath.isEmpty {
                guard let safeIn = resolveContainedPath(rawStdinPath, allowedRoots: [ciRoot]) else {
                    sendJSON(403, ["ok": false, "error": "stdin_path must reside inside Documents/CI"], on: conn)
                    return
                }
                resolvedStdinPath = safeIn
            }
            let stdinData: Data?
            if let stdinB64 {
                guard let decoded = Data(base64Encoded: stdinB64) else {
                    sendJSON(400, ["ok": false, "error": "Invalid base64 in stdin_b64"], on: conn)
                    return
                }
                stdinData = decoded
            } else if let stdinStr {
                stdinData = Data(stdinStr.utf8)
            } else {
                stdinData = nil
            }

            let reqTimeout = (json["timeout_sec"] as? Int).map { Int32(min(max($0, 1), Int(Self.maxExecTimeoutSec))) }
                ?? Self.defaultExecTimeoutSec

            execQueue.async {
                do {
                    try FileManager.default.createDirectory(atPath: cwdPath, withIntermediateDirectories: true)
                } catch {
                    self.sendJSON(500, ["ok": false, "error": "Failed to create cwd: \(error.localizedDescription)"], on: conn)
                    return
                }
                let runID = UUID().uuidString
                let outURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-out-\(runID).bin")
                let errURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-err-\(runID).bin")
                var tempInURL: URL? = nil
                var finalInPath = resolvedStdinPath
                if finalInPath.isEmpty, let stdinData {
                    let inURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-in-\(runID).bin")
                    do {
                        try stdinData.write(to: inURL)
                    } catch {
                        self.sendJSON(500, ["ok": false, "error": "Failed to write stdin temp file: \(error.localizedDescription)"], on: conn)
                        return
                    }
                    tempInURL = inURL
                    finalInPath = inURL.path
                }
                var timedOut = false
                defer {
                    if !timedOut {
                        try? FileManager.default.removeItem(at: outURL)
                        try? FileManager.default.removeItem(at: errURL)
                        if let tempInURL { try? FileManager.default.removeItem(at: tempInURL) }
                    }
                }

                let argvStrings = [binPath] + extraArgs
                let envStrings = envMap.map { "\($0.key)=\($0.value)" }
                let cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
                let cEnvp: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
                defer {
                    if !timedOut {
                        for p in cArgv { free(p) }
                        for p in cEnvp { free(p) }
                    }
                }

                var errBuf = [CChar](repeating: 0, count: 512)
                var snapshotReset: Int32 = 0
                let t0 = CFAbsoluteTimeGetCurrent()
                let rc: Int32 = cArgv.withUnsafeBufferPointer { ab in
                    cEnvp.withUnsafeBufferPointer { eb in
                        let avPtr = UnsafePointer<UnsafePointer<CChar>?>(OpaquePointer(ab.baseAddress))
                        let evPtr = UnsafePointer<UnsafePointer<CChar>?>(OpaquePointer(eb.baseAddress))
                        return henge_tl_run_ci(
                            binPath,
                            Int32(argvStrings.count), avPtr,
                            Int32(envStrings.count), evPtr,
                            cwdPath,
                            finalInPath.isEmpty ? nil : finalInPath,
                            outURL.path,
                            errURL.path,
                            reqTimeout,
                            &snapshotReset,
                            &errBuf, errBuf.count
                        )
                    }
                }
                if rc == -2 { timedOut = true }
                let elapsedMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                let outRead = self.readBoundedFile(outURL)
                let errRead = self.readBoundedFile(errURL)
                let stdoutText = String(decoding: outRead.data, as: UTF8.self)
                let stderrText = String(decoding: errRead.data, as: UTF8.self)
                let combinedText = stdoutText + stderrText
                let errText = String(cString: errBuf)
                let jitUsed = Int(henge_tl_ci_jit_used())
                let jitTotal = Int(henge_tl_ci_jit_total())
                let wedged = henge_tl_ci_wedged() != 0
                let status = (rc == -2) ? 504 : 200

                self.sendJSON(status, [
                    "ok": rc >= 0 && errText.isEmpty,
                    "exit_code": Int(rc),
                    "duration_ms": (elapsedMs * 100.0).rounded() / 100.0,
                    "stdout": stdoutText,
                    "stderr": stderrText,
                    "output": combinedText,
                    "stdout_bytes": outRead.totalBytes,
                    "stderr_bytes": errRead.totalBytes,
                    "output_bytes": outRead.totalBytes + errRead.totalBytes,
                    "stdout_truncated": outRead.truncated,
                    "stderr_truncated": errRead.truncated,
                    "truncated": outRead.truncated || errRead.truncated,
                    "snapshot_reset": snapshotReset != 0,
                    "wedged": wedged,
                    "error": errText,
                    "jobs_run": Int(henge_tl_ci_jobs_run()),
                    "jit_used_bytes": jitUsed,
                    "jit_total_bytes": jitTotal,
                    "jit_remaining_bytes": max(0, jitTotal - jitUsed)
                ], on: conn)
            }
            return
        }
        sendJSON(404, ["ok": false, "error": "Unknown endpoint"], on: conn)
    }
}
