import Foundation
import Network
import UIKit

/// Local USB-only HTTP/1.1 CI worker bound strictly to 127.0.0.1:2727.
/// Reached from a Linux/macOS host over USB via `iproxy 2727 2727`.
final class CIWorker {
    static let shared = CIWorker()
    static let port: UInt16 = 2727

    private let queue = DispatchQueue(label: "com.henge.ci-worker", qos: .userInitiated)
    private let execQueue = DispatchQueue(label: "com.henge.ci-exec", qos: .userInitiated)
    private let startTime = CFAbsoluteTimeGetCurrent()
    private static let maxRequestBytes = 8 * 1024 * 1024
    private static let maxOutputBytes = 4 * 1024 * 1024
    private var listener: NWListener?
    private var started = false

    private var docsURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    func start() {
        queue.async {
            guard !self.started else { return }
            self.started = true
            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = true
            }
            do {
                let params = NWParameters.tcp
                params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: Self.port)!)
                let listener = try NWListener(using: params)
                listener.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready:
                        HengeLog.log("ci", "CI worker listening on 127.0.0.1:\(Self.port)")
                    case .failed(let err):
                        HengeLog.log("ci", "CI worker listener failed: \(err)")
                        listener.cancel()
                        self?.listener = nil
                        self?.started = false
                    case .cancelled:
                        self?.listener = nil
                        self?.started = false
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
            }
        }
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        var buffer = Data()
        func receiveMore() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
                guard let self else { conn.cancel(); return }
                if let data, !data.isEmpty { buffer.append(data) }
                if buffer.count > Self.maxRequestBytes {
                    self.sendJSON(413, ["ok": false, "error": "Request too large"], on: conn)
                    return
                }
                if let req = self.parseHTTP(buffer) {
                    self.dispatch(req, on: conn)
                    return
                }
                if isComplete || error != nil {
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
        let body: Data
    }

    private func parseHTTP(_ data: Data) -> HTTPRequest? {
        guard let sep = data.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let headerData = data[..<sep.lowerBound]
        guard let headerStr = String(data: headerData, encoding: .utf8) else { return nil }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0])
        let path = String(parts[1])
        var contentLength = 0
        for line in lines.dropFirst() {
            if line.lowercased().hasPrefix("content-length:") {
                let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                guard let parsed = Int(val), parsed >= 0, parsed <= Self.maxRequestBytes else { return nil }
                contentLength = parsed
            }
        }
        let bodyStart = sep.upperBound
        if data.count < bodyStart + contentLength { return nil }
        let body = data.subdata(in: bodyStart..<(bodyStart + contentLength))
        return HTTPRequest(method: method, path: path, body: body)
    }

    private func sendJSON(_ status: Int, _ obj: [String: Any], on conn: NWConnection) {
        let body = (try? JSONSerialization.data(withJSONObject: obj, options: [])) ?? Data("{}".utf8)
        let reason = status == 200 ? "OK" : (status == 400 ? "Bad Request" : (status == 404 ? "Not Found" : "Error"))
        let header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var resp = Data(header.utf8)
        resp.append(body)
        conn.send(content: resp, completion: .contentProcessed { _ in conn.cancel() })
    }

    private func resolveDocPath(_ raw: String) -> String {
        let docs = docsURL.path
        if raw.hasPrefix("/Documents/") {
            return docs + "/" + String(raw.dropFirst("/Documents/".count))
        }
        if raw == "/Documents" {
            return docs
        }
        if raw.hasPrefix("/") {
            return raw
        }
        return docs + "/" + raw
    }

    private func dispatch(_ req: HTTPRequest, on conn: NWConnection) {
        let route = req.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? req.path
        if req.method == "GET" && route == "/health" {
            let jitUsed = Int(henge_tl_ci_jit_used())
            let jitTotal = Int(henge_tl_ci_jit_total())
            let jitReady = jitTotal > 0 && JITBootstrap.ready
            let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? ""
            let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
            let payload: [String: Any] = [
                "ok": true,
                "device": HengeLog.deviceModel,
                "version": version,
                "build": build,
                "uptime_sec": Int(CFAbsoluteTimeGetCurrent() - startTime),
                "jit_ready": jitReady,
                "jit_used_bytes": jitUsed,
                "jit_total_bytes": jitTotal,
                "jit_remaining_bytes": max(0, jitTotal - jitUsed),
                "jobs_run": Int(henge_tl_ci_jobs_run()),
                "in_flight": henge_tl_ci_in_flight() != 0,
                "documents": docsURL.path
            ]
            sendJSON(200, payload, on: conn)
            return
        }
        if req.method == "POST" && route == "/run" {
            if henge_tl_ci_jit_total() == 0 || !JITBootstrap.ready {
                sendJSON(503, ["ok": false, "error": "JIT prewarm not ready yet"], on: conn)
                return
            }
            guard let json = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any],
                  let rawPath = json["path"] as? String, !rawPath.isEmpty else {
                sendJSON(400, ["ok": false, "error": "Missing 'path' in JSON body"], on: conn)
                return
            }
            let binPath = resolveDocPath(rawPath)
            let extraArgs = ((json["args"] as? [String]) ?? []).map { arg in
                (arg == "/Documents" || arg.hasPrefix("/Documents/")) ? resolveDocPath(arg) : arg
            }
            let envMap = (json["env"] as? [String: String]) ?? [:]
            let rawCwd = json["cwd"] as? String
            let cwdPath = rawCwd.map(resolveDocPath) ?? docsURL.appendingPathComponent("CI", isDirectory: true).path
            let stdinStr = json["stdin"] as? String
            let rawStdinPath = json["stdin_path"] as? String

            execQueue.async {
                try? FileManager.default.createDirectory(atPath: cwdPath, withIntermediateDirectories: true)
                let outURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-out-\(UUID().uuidString).txt")
                var tempInURL: URL? = nil
                var resolvedInPath: String = ""
                if let rawStdinPath, !rawStdinPath.isEmpty {
                    resolvedInPath = self.resolveDocPath(rawStdinPath)
                } else if let stdinStr {
                    let inURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-in-\(UUID().uuidString).txt")
                    try? Data(stdinStr.utf8).write(to: inURL)
                    tempInURL = inURL
                    resolvedInPath = inURL.path
                }
                defer {
                    try? FileManager.default.removeItem(at: outURL)
                    if let tempInURL { try? FileManager.default.removeItem(at: tempInURL) }
                }
                let argvStrings = [binPath] + extraArgs
                let envStrings = envMap.map { "\($0.key)=\($0.value)" }

                let cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
                let cEnvp: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
                defer {
                    for p in cArgv { free(p) }
                    for p in cEnvp { free(p) }
                }

                var errBuf = [CChar](repeating: 0, count: 512)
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
                            resolvedInPath.isEmpty ? nil : resolvedInPath,
                            outURL.path,
                            &errBuf, errBuf.count
                        )
                    }
                }
                let elapsedMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
                let rawData = (try? Data(contentsOf: outURL)) ?? Data()
                let totalBytes = rawData.count
                let truncated = totalBytes > Self.maxOutputBytes
                let slice = truncated ? rawData.prefix(Self.maxOutputBytes) : rawData
                let outText = String(decoding: slice, as: UTF8.self)
                let errText = String(cString: errBuf)
                let jitUsed = Int(henge_tl_ci_jit_used())
                let jitTotal = Int(henge_tl_ci_jit_total())

                self.sendJSON(200, [
                    "ok": rc >= 0 && errText.isEmpty,
                    "exit_code": Int(rc),
                    "duration_ms": (elapsedMs * 100.0).rounded() / 100.0,
                    "output": outText,
                    "output_bytes": totalBytes,
                    "truncated": truncated,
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
