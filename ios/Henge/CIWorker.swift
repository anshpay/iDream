import BackgroundTasks
import Combine
import CommonCrypto
import Foundation
import Network
import Security
import UIKit

/// Intended for trusted CI workloads only: native Mach-O binaries execute in-process
/// inside iDream's iOS sandbox. Requires explicit opt-in (Settings toggle or USB-AFC
/// marker) and uses a per-device Bearer token stored under
/// `Library/Application Support/CIWorker/.token` (outside `Documents/CI`).
final class CIWorker: ObservableObject {
    static let shared = CIWorker()
    static let port: UInt16 = 2727
    static let enabledKey = "ciWorkerEnabled"

    @Published private(set) var isListening = false

    enum BackgroundStatus {
        case unavailable
        case available(UUID, Int, Int)
        case requesting(UUID)
        case active(UUID, Int, Int)
        case ended(String)
    }

    @Published private(set) var backgroundStatus = BackgroundStatus.unavailable

    // All admission, grant and transport changes are serialized on the worker queue.
    private var running: [UUID: QueuedJob] = [:]
    private var backgroundJob: QueuedJob?
    private var backgroundTask: AnyObject?
    private var awaitingForeground = false
    private var foregroundObserver: AnyCancellable?

    private var reserved: Bool {
        // Cancellation can finish the system task before native commands return.
        backgroundJob != nil || awaitingForeground || running.values.contains { $0.requestIdentifier != nil }
    }

    private var candidate: QueuedJob? {
        guard !reserved, shouldRun, queuedJobs == 0,
              running.count == 1, let job = running.values.first, job.phase == .running, job.requestIdentifier == nil,
              !job.cancelFlag.cancelled, !job.state.eof, job.completed < job.specs.count,
              !activeConnections.values.contains(where: { $0.activePut != nil }) else { return nil }
        return job
    }

    private func publishBackground(_ status: BackgroundStatus) {
        DispatchQueue.main.async { self.backgroundStatus = status }
    }

    private func refreshCandidate() {
        guard !reserved else { return }
        if let job = candidate {
            publishBackground(.available(job.id, job.completed, job.specs.count))
        } else {
            publishBackground(.unavailable)
        }
    }

    @available(iOS 26.0, *)
    @MainActor func continueInBackground(_ id: UUID) {
        guard UIApplication.shared.applicationState == .active,
              let bundle = Bundle.main.bundleIdentifier else { return }
        let identifier = bundle + ".ci." + id.uuidString
        queue.sync { requestBackgroundLocked(id, identifier: identifier) }
    }

    @available(iOS 26.0, *)
    private func requestBackgroundLocked(_ id: UUID, identifier: String) {
        guard let job = candidate, job.id == id else { refreshCandidate(); return }
        let scheduler = BGTaskScheduler.shared
        backgroundJob = job
        guard scheduler.register(forTaskWithIdentifier: identifier, using: queue, launchHandler: { [weak self] task in
            guard let self, let task = task as? BGContinuedProcessingTask,
                  let current = self.backgroundJob, current.id == id,
                  self.backgroundTask == nil, current.phase == .running else {
                task.setTaskCompleted(success: false)
                return
            }
            task.expirationHandler = { [weak self] in self?.cancelBackground(id) }
            self.backgroundTask = task
            task.progress.totalUnitCount = Int64(current.specs.count + 1)
            self.updateBackground(current)
        }) else {
            endBackground(false, "Background processing unavailable. Keep iDream open.")
            return
        }
        let request = BGContinuedProcessingTaskRequest(identifier: identifier, title: "iDream CI",
                                                       subtitle: "Running the current job")
        request.strategy = .fail
        job.requestIdentifier = identifier
        do {
            try scheduler.submit(request)
            publishBackground(.requesting(id))
            queue.asyncAfter(deadline: .now() + 10) {
                guard self.backgroundJob?.id == id, self.backgroundTask == nil else { return }
                self.endBackground(false, "No background grant. Keep iDream open.")
            }
        } catch {
            endBackground(false, "Background request declined. Keep iDream open.")
        }
    }

    private func updateBackground(_ job: QueuedJob) {
        guard job === backgroundJob else { refreshCandidate(); return }
        if #available(iOS 26.0, *), let task = backgroundTask as? BGContinuedProcessingTask {
            task.progress.completedUnitCount = Int64(job.completed)
            publishBackground(.active(job.id, job.completed, job.specs.count))
        }
    }

    func cancelBackground(_ id: UUID) {
        queue.async {
            guard let job = self.backgroundJob, job.id == id else { return }
            self.closeConnectionLocked(job.state, reason: "Background job cancelled or expired. Started commands may still finish.")
        }
    }

    private func endBackground(_ success: Bool, _ message: String) {
        guard let job = backgroundJob else { return }
        backgroundJob = nil
        awaitingForeground = true
        if #available(iOS 26.0, *), let task = backgroundTask as? BGContinuedProcessingTask {
            if success { task.progress.completedUnitCount = task.progress.totalUnitCount }
            task.setTaskCompleted(success: success)
        } else if let identifier = job.requestIdentifier {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier)
        }
        backgroundTask = nil
        publishBackground(.ended(message))
        DispatchQueue.main.async {
            if UIApplication.shared.applicationState == .active { self.resumeAdmission() }
        }
    }

    private func resumeAdmission() {
        queue.async { self.awaitingForeground = false }
    }

    private static let queueKey = DispatchSpecificKey<UInt8>()
    private let queue: DispatchQueue = {
        let q = DispatchQueue(label: "com.henge.ci-worker", qos: .userInitiated)
        q.setSpecific(key: CIWorker.queueKey, value: 1)
        return q
    }()
    private let execQueue = DispatchQueue(label: "com.henge.ci-exec", qos: .userInitiated, attributes: .concurrent)
    private let startTime = CFAbsoluteTimeGetCurrent()

    private static let maxHeaderBytes = 16 * 1024
    private static let maxRequestBytes = 8 * 1024 * 1024
    private static let maxCASBytes = 64 * 1024 * 1024
    private static let maxCapturePoolSize = 4
    private static let maxParallelSlots = 4
    // Inbound+queued is hard-capped at 16 MiB. No command starts once totalOutboundBytes + 10 MiB > 15 MiB, and each running
    // one holds at most one 10 MiB response until it is sent or counted, so job responses stay under 5 + 4 * 10 MiB.
    private static let maxInboundAndQueuedBytes = 16 * 1024 * 1024
    private static let maxOutboundJobBytes = 15 * 1024 * 1024
    private static let maxSerializedResponseBytes = 10 * 1024 * 1024
    private static let maxOutputBytes = 4 * 1024 * 1024
    private static let maxNormalConnections = 60
    private static let maxActiveConnections = 64
    private static let maxQueuedJobs = 48
    private static let maxArgsCount = 4096
    private static let maxEnvCount = 512
    private static let arenaLowThresholdBytes = 32 * 1024 * 1024
    private static let readTimeoutSec: TimeInterval = 15.0
    private static let sendTimeoutSec: TimeInterval = 30.0
    private static let defaultExecTimeoutSec: Int32 = 300
    private static let maxExecTimeoutSec: Int32 = 1800
    private static let maxQueueTimeoutSec: Int = 300

    private final class CancelFlag {
        var cancelled = false
    }

    private enum JobPhase {
        case queued
        case running
        case finished
    }

    private final class CaptureBufferPair {
        let stdout: UnsafeMutableRawPointer
        let stderr: UnsafeMutableRawPointer
        let capacity: Int
        var leaked = false
        init?(capacity: Int) {
            guard let out = malloc(capacity) else { return nil }
            guard let err = malloc(capacity) else { free(out); return nil }
            out.bindMemory(to: UInt8.self, capacity: capacity)
            err.bindMemory(to: UInt8.self, capacity: capacity)
            self.stdout = out; self.stderr = err; self.capacity = capacity
        }
        deinit { if !leaked { free(stdout); free(stderr) } }
    }

    private enum ConnPhase { case reading, busy, closed }

    private final class ActivePut {
        let digest, tempName: String
        let expectedLength: Int
        let keepAlive: Bool
        var dirFD: Int32, fd: Int32, written = 0
        var shaCtx = CC_SHA256_CTX()
        init(digest: String, tempName: String, expectedLength: Int, keepAlive: Bool, dirFD: Int32, fd: Int32) {
            self.digest = digest; self.tempName = tempName
            self.expectedLength = expectedLength; self.keepAlive = keepAlive
            self.dirFD = dirFD; self.fd = fd
            CC_SHA256_Init(&self.shaCtx)
        }
        func abortAndCleanup() {
            if fd >= 0 { close(fd); fd = -1 }
            if dirFD >= 0 {
                _ = unlinkat(dirFD, tempName, 0)
                close(dirFD); dirFD = -1
            }
        }
        deinit { abortAndCleanup() }
    }

    private final class ConnState {
        let conn: NWConnection
        let connID: ObjectIdentifier
        let cancelFlag = CancelFlag()
        let generation: UInt64
        var phase: ConnPhase = .reading
        var streaming = false
        var networkAuthorized = false
        var buffer = Data()
        var bufferedAccounted = 0
        var receiveInFlight = false, eof = false, sentContinue = false, currentKeepAlive = false
        var readTimeout: DispatchWorkItem?
        var activePut: ActivePut?
        init(conn: NWConnection, generation: UInt64) {
            self.conn = conn; self.connID = ObjectIdentifier(conn); self.generation = generation
        }
    }

    private struct RunSpec {
        let binPath, cwdPath: String
        let ownedJobDir: String?
        let canCleanupCwd: Bool
        let resolvedStdinPath: String
        let reqTimeout: Int32
        let extraArgs: [String]
        let envMap: [String: String]
        let stdinData: Data?
        let reqMutableEpoch: UInt64?
        var ciOnce: Bool = false
    }

    private final class QueuedJob {
        let id = UUID()
        var requestIdentifier: String?
        var completed = 0
        var passed = false
        var phase: JobPhase = .queued
        var expiryTimer: DispatchSourceTimer?
        let state: ConnState
        var conn: NWConnection { state.conn }
        var connID: ObjectIdentifier { state.connID }
        var cancelFlag: CancelFlag { state.cancelFlag }
        var generation: UInt64 { state.generation }
        let enqueueUptimeNs = DispatchTime.now().uptimeNanoseconds
        let reqQueueTimeout: Int
        let reqMutableEpoch: UInt64?
        let payloadBytes: Int
        let specs: [RunSpec]
        let batchTimeout: TimeInterval?
        let failFast: Bool
        let parallel: Int

        init(state: ConnState, specs: [RunSpec], payloadBytes: Int, queueTimeout: Int, batchTimeout: TimeInterval?, failFast: Bool, parallel: Int) {
            self.state = state
            self.specs = specs
            self.payloadBytes = payloadBytes
            self.reqQueueTimeout = queueTimeout
            self.reqMutableEpoch = specs.compactMap(\.reqMutableEpoch).first
            self.batchTimeout = batchTimeout
            self.failFast = failFast
            self.parallel = parallel
        }
    }

    private var listener: NWListener?
    private enum Binding {
        case loopback, invalid
        case network(local: Data, peer: Data)

        init(_ arguments: [String]) {
            func address(_ flag: String, _ value: String) -> Data? {
                guard value.hasPrefix(flag + "=") else { return nil }
                let parts = value.dropFirst(flag.count + 1).split(separator: ".", omittingEmptySubsequences: false)
                let bytes = parts.compactMap { UInt8($0) }
                guard parts.count == 4, bytes.count == 4, bytes[0] == 100, (64...127).contains(bytes[1]),
                      bytes.map(String.init).joined(separator: ".") == value.dropFirst(flag.count + 1) else { return nil }
                return Data(bytes)
            }
            let bind = "--ci-bind-address", allow = "--ci-allow-peer"
            let flags = arguments.filter {
                let arg = $0.trimmingCharacters(in: .whitespacesAndNewlines)
                return arg.hasPrefix(bind) || arg.hasPrefix(allow)
            }
            if flags.isEmpty { self = .loopback; return }
            guard flags.count == 2, let local = flags.compactMap({ address(bind, $0) }).first,
                  let peer = flags.compactMap({ address(allow, $0) }).first, local != peer else {
                self = .invalid; return
            }
            self = .network(local: local, peer: peer)
        }
    }

    private let binding = Binding(ProcessInfo.processInfo.arguments)
    var networkMode: Bool {
        if case .loopback = binding { return false }
        return true
    }
    private var monitor: NWPathMonitor?
    private var boundInterface: NWInterface?
    private var started = false
    private var shouldRun = false
    private var didBootPrune = false
    private var runGeneration: UInt64 = 0
    private var activeConnections: [ObjectIdentifier: ConnState] = [:]
    private var queuedJobList: [ObjectIdentifier: QueuedJob] = [:]
    private var pendingQueue: [QueuedJob] = []
    private var activeJobWorkspaces: Set<String> = []
    private var activeCommandCwds: Set<String> = []
    private var execDrainers = 0
    private var activeSendFinishers: [ObjectIdentifier: () -> Void] = [:]
    private let capturePoolLock = NSLock()
    private var capturePool: [CaptureBufferPair] = []
    private var capturePoolClosed = false
    private let outboundCond = NSCondition()
    private var outboundSignalGen: UInt64 = 0
    private var totalBufferedBytes: Int = 0
    private var queuedPayloadBytes: Int = 0
    private var totalOutboundBytes: Int = 0
    private var queuedJobs: Int = 0
    private var activeJobs: Int { running.count }
    private var mutableEpoch: UInt64 = 1
    private let bootID: String = UUID().uuidString
    private let bootDate: Date = Date()
    private let ciOnceMode: Bool
    private var swiftConsumed = false
    private var authToken: String = ""
    private var cacheEpoch: String = ""

    private init() {
        let once = ProcessInfo.processInfo.arguments.contains("--ci-mode=swift")
        self.ciOnceMode = once
        _ = henge_tl_ci_init_mode(once ? 1 : 0)
        foregroundObserver = NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.resumeAdmission() }
    }

    private var docsURL: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    private var ciRootURL: URL {
        docsURL.appendingPathComponent("CI", isDirectory: true)
    }

    private var supportRootURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("CIWorker", isDirectory: true)
    }

    private var enabledMarkerURL: URL {
        supportRootURL.appendingPathComponent(".enabled")
    }

    private var tokenFileURL: URL {
        supportRootURL.appendingPathComponent(".token")
    }

    private var epochFileURL: URL {
        supportRootURL.appendingPathComponent(".epoch")
    }

    var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: Self.enabledKey) ||
            FileManager.default.fileExists(atPath: enabledMarkerURL.path)
    }

    func setEnabled(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: Self.enabledKey)
        if enabled {
            try? FileManager.default.createDirectory(at: supportRootURL, withIntermediateDirectories: true)
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: supportRootURL.path)
            if !FileManager.default.fileExists(atPath: enabledMarkerURL.path) {
                try? Data("1\n".utf8).write(to: enabledMarkerURL, options: .atomic)
            }
            startIfEnabled()
        } else {
            try? FileManager.default.removeItem(at: enabledMarkerURL)
            try? FileManager.default.removeItem(at: ciRootURL.appendingPathComponent(".enabled"))
            stop()
        }
    }

    func startIfEnabled() {
        guard isEnabled else {
            queue.async {
                if self.started || self.shouldRun {
                    self.stopLocked()
                }
            }
            return
        }
        start()
    }

    private static func isValidSHA256(_ s: String) -> Bool {
        s.count == 64 && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }

    private func openCASDirFD(create: Bool) -> Int32 {
        var dirFD = open(docsURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else { return -1 }
        for comp in ["CI", "immutable", "cas"] {
            var nextFD = openat(dirFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            if nextFD < 0 && create && errno == ENOENT {
                if mkdirat(dirFD, comp, 0o755) == 0 || errno == EEXIST {
                    nextFD = openat(dirFD, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                }
            }
            close(dirFD)
            guard nextFD >= 0 else { return -1 }
            dirFD = nextFD
        }
        return dirFD
    }

    private func acquireCaptureBuffers() -> CaptureBufferPair? {
        capturePoolLock.lock()
        let pooled = capturePool.popLast()
        capturePoolLock.unlock()
        if let pooled { return pooled }
        return CaptureBufferPair(capacity: Self.maxOutputBytes)
    }

    private func releaseCaptureBuffers(_ pair: CaptureBufferPair, timedOut: Bool) {
        if timedOut { pair.leaked = true; return }
        capturePoolLock.lock()
        if !capturePoolClosed && capturePool.count < Self.maxCapturePoolSize { capturePool.append(pair) }
        capturePoolLock.unlock()
    }

    private static func isHexUUID32(_ name: String) -> Bool {
        guard name.count == 32 else { return false }
        return name.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 97 && b <= 102) || (b >= 65 && b <= 70)
        }
    }

    /// Runs once per app boot. Prunes stale CI files without touching recently uploaded live workspaces or temp transfers.
    private func pruneStaleCIFiles() -> Bool {
        let fm = FileManager.default
        let cutoff = bootDate.addingTimeInterval(-24 * 3600)
        let uploadSafeCutoff = bootDate.addingTimeInterval(-3600)
        var prunedCI = false
        // Remove any leftover temp stdin/capture files from prior launches/timeouts.
        let tmpDir = fm.temporaryDirectory
        if let items = try? fm.contentsOfDirectory(at: tmpDir, includingPropertiesForKeys: nil) {
            for url in items where url.lastPathComponent.hasPrefix("ci-in-") ||
                url.lastPathComponent.hasPrefix("ci-out-") ||
                url.lastPathComponent.hasPrefix("ci-err-") {
                try? fm.removeItem(at: url)
            }
        }
        // Clean legacy token and opt-in marker out of Documents/CI if present from earlier builds.
        try? fm.removeItem(at: ciRootURL.appendingPathComponent(".token"))
        try? fm.removeItem(at: ciRootURL.appendingPathComponent(".enabled"))
        // Only prune abandoned 32-hex job workspaces strictly older than the boot upload-safety window.
        let jobsDir = ciRootURL.appendingPathComponent("jobs", isDirectory: true)
        if let items = try? fm.contentsOfDirectory(at: jobsDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in items where Self.isHexUUID32(url.lastPathComponent) {
                if let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
                   mtime < uploadSafeCutoff {
                    try? fm.removeItem(at: url)
                }
            }
        }
        for workDir in [
            ciRootURL.appendingPathComponent("work", isDirectory: true),
            ciRootURL.appendingPathComponent("immutable/work", isDirectory: true)
        ] {
            if let items = try? fm.contentsOfDirectory(at: workDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
                for url in items {
                    let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                    if url.lastPathComponent.hasPrefix(".tmp-") {
                        if let mtime, mtime < uploadSafeCutoff {
                            try? fm.removeItem(at: url)
                        }
                        continue
                    }
                    if let mtime, mtime < cutoff {
                        if (try? fm.removeItem(at: url)) != nil { prunedCI = true }
                    }
                }
            }
        }
        for binDir in [
            ciRootURL.appendingPathComponent("bin", isDirectory: true),
            ciRootURL.appendingPathComponent("immutable/bin", isDirectory: true)
        ] {
            if let items = try? fm.contentsOfDirectory(at: binDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
                for url in items where url.lastPathComponent.hasPrefix(".tmp-") {
                    if let mtime = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
                       mtime < uploadSafeCutoff {
                        try? fm.removeItem(at: url)
                    }
                }
                let liveItems = items.filter { !$0.lastPathComponent.hasPrefix(".tmp-") }
                if liveItems.count > 24 {
                    let sorted = liveItems.sorted {
                        let a = (try? $0.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
                        let b = (try? $1.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
                        return a > b
                    }
                    for old in sorted.dropFirst(24) {
                        if (try? fm.removeItem(at: old)) != nil { prunedCI = true }
                    }
                }
            }
        }
        let casFD = openCASDirFD(create: false)
        if casFD >= 0 {
            if let dir = fdopendir(casFD) {
                defer { closedir(dir) }
                let cutoffSec = uploadSafeCutoff.timeIntervalSince1970
                while let ent = readdir(dir) {
                    let name = withUnsafePointer(to: &ent.pointee.d_name) {
                        $0.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: ent.pointee.d_name)) { String(cString: $0) }
                    }
                    guard name.hasPrefix(".tmp-") else { continue }
                    var st = stat()
                    if fstatat(casFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
                       (st.st_mode & S_IFMT) == S_IFREG,
                       TimeInterval(st.st_mtimespec.tv_sec) < cutoffSec {
                        _ = unlinkat(casFD, name, 0)
                    }
                }
            } else {
                close(casFD)
            }
        }
        return prunedCI
    }

    func start() {
        queue.async {
            guard !self.networkMode || self.runGeneration == 0 else { return }
            self.shouldRun = true
            self.startLocked()
        }
    }

    private func startLocked() {
        guard self.shouldRun, !self.started else { return }
        self.started = true
        capturePoolLock.lock(); capturePoolClosed = false; capturePoolLock.unlock()
        self.runGeneration &+= 1
        switch binding {
        case .invalid:
            stopNetworkLocked()
        case .loopback:
            authToken = loadOrCreateAuthToken()
            listenLocked(on: .loopback)
        case let .network(local, _):
            guard let token = Self.readNetworkToken(at: tokenFileURL),
                  let address = IPv4Address(local) else { stopNetworkLocked(); return }
            authToken = token
            let monitor = NWPathMonitor()
            self.monitor = monitor
            monitor.pathUpdateHandler = { [weak self, weak monitor] path in
                guard let self, let monitor, self.monitor === monitor else { return }
                guard path.status == .satisfied, let interface = Self.activeInterface(local, on: path),
                      self.boundInterface == nil || self.boundInterface == interface else {
                    self.stopNetworkLocked(); return
                }
                if self.boundInterface == nil {
                    self.boundInterface = interface
                    self.listenLocked(on: address)
                }
            }
            monitor.start(queue: queue)
        }
    }

    private static func activeInterface(_ local: Data, on path: NWPath) -> NWInterface? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(first) }
        var match: NWInterface?
        let flags = UInt32(IFF_UP | IFF_RUNNING)
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let item = entry.pointee
            guard let addr = item.ifa_addr, addr.pointee.sa_family == AF_INET,
                  item.ifa_flags & flags == flags else { continue }
            var ip = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            guard Data(bytes: &ip, count: 4) == local else { continue }
            let name = String(cString: item.ifa_name)
            let index = Int(if_nametoindex(item.ifa_name))
            guard match == nil, let unit = UInt32(name.dropFirst(4)), name == "utun\(unit)", index > 0,
                  let interface = path.availableInterfaces.first(where: { $0.index == index && $0.name == name })
            else { return nil }
            match = interface
        }
        return match
    }

    private func stopNetworkLocked() {
        HengeLog.log("ci", "Network CI worker stopped. Check configuration and relaunch.")
        stopLocked()
    }

    private func listenLocked(on address: IPv4Address) {
        let gen = self.runGeneration
        var pruned = false
        if !self.didBootPrune {
            self.didBootPrune = true
            pruned = self.pruneStaleCIFiles()
        }
        self.cacheEpoch = self.loadOrCreateCacheEpoch(forceRotate: pruned)
        DispatchQueue.main.async {
            UIApplication.shared.isIdleTimerDisabled = true
        }
        do {
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = NWEndpoint.hostPort(
                host: .ipv4(address),
                port: NWEndpoint.Port(rawValue: Self.port)!
            )
            if networkMode {
                guard let boundInterface else { stopNetworkLocked(); return }
                params.requiredInterface = boundInterface
            }
            let listener = try NWListener(using: params)
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                guard let self, let listener, self.listener === listener else { return }
                switch state {
                case .ready:
                    HengeLog.log("ci", self.networkMode ? "Network CI worker listening" : "CI worker listening on 127.0.0.1:\(Self.port)")
                    DispatchQueue.main.async { self.isListening = true }
                case .waiting where self.networkMode, .cancelled where self.networkMode:
                    self.stopNetworkLocked()
                case .failed(let err):
                    if self.networkMode { self.stopNetworkLocked(); return }
                    HengeLog.log("ci", "CI worker listener failed: \(err)")
                    listener.cancel()
                    self.listener = nil
                    self.started = false
                    DispatchQueue.main.async { self.isListening = false }
                    if self.shouldRun && self.runGeneration == gen {
                        self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                            guard let self, self.shouldRun, self.runGeneration == gen, !self.started else { return }
                            self.startLocked()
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
                self?.handle(conn, generation: gen)
            }
            listener.start(queue: self.queue)
            self.listener = listener
        } catch {
            if networkMode { stopNetworkLocked(); return }
            HengeLog.log("ci", "CI worker failed to start: \(error)")
            self.started = false
            DispatchQueue.main.async { self.isListening = false }
        }
    }

    func stop() {
        queue.async {
            self.stopLocked()
        }
    }

    private func stopLocked() {
        let wasActive = self.started || self.shouldRun || self.listener != nil
        self.shouldRun = false
        self.runGeneration &+= 1
        monitor?.cancel()
        monitor = nil
        boundInterface = nil
        self.listener?.cancel()
        self.listener = nil
        self.started = false
        let pending = Array(self.queuedJobList.values)
        self.queuedJobList.removeAll()
        self.pendingQueue.removeAll()
        for job in pending where job.phase == .queued {
            job.phase = .finished
            job.expiryTimer?.cancel()
            job.expiryTimer = nil
            self.queuedJobs = max(0, self.queuedJobs - 1)
            self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
            job.specs.forEach(self.releaseOwnedWorkspaceLocked)
        }
        for st in Array(self.activeConnections.values) {
            self.closeConnectionLocked(st)
        }
        self.activeConnections.removeAll()
        self.totalBufferedBytes = 0
        capturePoolLock.lock(); capturePoolClosed = true; capturePool.removeAll(); capturePoolLock.unlock()
        self.signalOutboundWaiters()
        if wasActive {
            DispatchQueue.main.async {
                UIApplication.shared.isIdleTimerDisabled = false
                self.isListening = false
            }
        }
    }

    private static func readNetworkToken(at url: URL) -> String? {
        let dir = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { return nil }
        defer { close(dir) }
        let fd = openat(dir, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o7777 == 0o600, info.st_size == 64 || info.st_size == 65 else { return nil }
        var bytes = [UInt8](repeating: 0, count: 66)
        let count = read(fd, &bytes, 66)
        guard count == info.st_size, count == 64 || bytes[64] == 10,
              let token = String(bytes: bytes.prefix(64), encoding: .ascii),
              token.allSatisfy({ $0.isHexDigit }) else { return nil }
        return token
    }

    private func loadOrCreateAuthToken() -> String {
        let fm = FileManager.default
        try? fm.createDirectory(at: supportRootURL, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: supportRootURL.path)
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

    private func loadOrCreateCacheEpoch(forceRotate: Bool = false) -> String {
        let fm = FileManager.default
        try? fm.createDirectory(at: supportRootURL, withIntermediateDirectories: true)
        if !forceRotate,
           let existing = try? String(contentsOf: epochFileURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
           existing.count >= 16 {
            return existing
        }
        let epoch = UUID().uuidString.lowercased()
        try? Data((epoch + "\n").utf8).write(to: epochFileURL, options: .atomic)
        return epoch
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

    private func releaseOwnedWorkspaceLocked(_ job: RunSpec) {
        guard let dir = job.ownedJobDir else { return }
        if job.canCleanupCwd && henge_tl_ci_wedged() == 0 {
            let cleanupTarget = job.cwdPath
            DispatchQueue.global(qos: .utility).async { [weak self] in
                try? FileManager.default.removeItem(atPath: cleanupTarget)
                self?.queue.async {
                    self?.activeJobWorkspaces.remove(dir)
                }
            }
        } else {
            self.activeJobWorkspaces.remove(dir)
        }
    }

    private func cancelQueuedJobLocked(_ job: QueuedJob, expired: Bool) {
        guard job.phase == .queued else { return }
        job.phase = .finished
        job.expiryTimer?.cancel()
        job.expiryTimer = nil
        self.queuedJobList.removeValue(forKey: job.connID)
        self.pendingQueue.removeAll { $0 === job }
        self.queuedJobs = max(0, self.queuedJobs - 1)
        refreshCandidate()
        self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
        self.signalOutboundWaiters()
        job.specs.forEach(self.releaseOwnedWorkspaceLocked)
        if expired {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let waitedSec = Int(nowNs >= job.enqueueUptimeNs ? (nowNs - job.enqueueUptimeNs) / 1_000_000_000 : 0)
            self.sendJSON(504, [
                "ok": false,
                "pre_dispatch": true,
                "queue_timed_out": true,
                "wedged": false,
                "error": "Job expired in queue after \(waitedSec)s before execution"
            ], on: job.conn, connID: job.connID)
        } else if let st = self.activeConnections[job.connID] {
            self.closeConnectionLocked(st)
        } else {
            job.conn.cancel()
        }
    }

    private func closeConnectionLocked(_ state: ConnState, reason: String = "CI connection closed.") {
        guard state.phase != .closed else { return }
        state.phase = .closed
        state.cancelFlag.cancelled = true
        if backgroundJob?.state === state { endBackground(false, reason) }
        let refresh = state.activePut != nil || running.values.contains(where: { $0.state === state })
        state.readTimeout?.cancel(); state.readTimeout = nil
        state.activePut?.abortAndCleanup(); state.activePut = nil
        if refresh { refreshCandidate() }
        if state.bufferedAccounted > 0 {
            self.totalBufferedBytes = max(0, self.totalBufferedBytes - state.bufferedAccounted)
            state.bufferedAccounted = 0
        }
        state.buffer.removeAll(keepingCapacity: false)
        self.activeConnections.removeValue(forKey: state.connID)
        self.activeSendFinishers[state.connID]?()
        if let job = self.queuedJobList[state.connID] {
            self.cancelQueuedJobLocked(job, expired: false)
        }
        state.conn.cancel()
    }

    private func consumeBufferLocked(_ state: ConnState, count: Int) {
        let n = min(count, state.buffer.count)
        guard n > 0 else { return }
        state.buffer = (n == state.buffer.count) ? Data() : Data(state.buffer[n...])
        let dec = min(n, state.bufferedAccounted)
        state.bufferedAccounted -= dec
        self.totalBufferedBytes = max(0, self.totalBufferedBytes - dec)
    }

    private func failReadingLocked(_ state: ConnState, _ status: Int, _ msg: String, retryable: Bool = false, suppressBody: Bool = false) {
        if let put = state.activePut {
            put.abortAndCleanup()
            state.activePut = nil
            refreshCandidate()
        }
        state.readTimeout?.cancel(); state.readTimeout = nil
        state.phase = .busy
        if networkMode && !state.networkAuthorized {
            sendRawJSON(401, body: Data(), on: state.conn, connID: state.connID, keepAlive: false, contentType: nil)
            return
        }
        if suppressBody {
            self.sendRawJSON(status, body: Data(), on: state.conn, connID: state.connID, keepAlive: false, contentType: nil, headContentLength: 0)
            return
        }
        var obj: [String: Any] = ["ok": false, "pre_dispatch": true, "error": msg]
        if retryable { obj["retryable"] = true }
        self.sendJSON(status, obj, on: state.conn, connID: state.connID, keepAlive: false)
    }

    private func armReadTimeoutLocked(_ state: ConnState) {
        state.readTimeout?.cancel()
        let work = DispatchWorkItem { [weak self, weak state] in
            guard let self, let state, state.phase == .reading else { return }
            state.readTimeout = nil
            if state.activePut == nil && state.buffer.isEmpty {
                self.closeConnectionLocked(state)
            } else {
                self.failReadingLocked(state, 408, "Request read timeout")
            }
        }
        state.readTimeout = work
        self.queue.asyncAfter(deadline: .now() + Self.readTimeoutSec, execute: work)
    }

    private func startReadingNextRequestLocked(_ state: ConnState) {
        guard state.phase != .closed, !state.cancelFlag.cancelled, !state.eof,
              state.generation == self.runGeneration, self.shouldRun else {
            self.closeConnectionLocked(state)
            return
        }
        state.phase = .reading
        state.streaming = false
        state.sentContinue = false
        state.networkAuthorized = false
        armReadTimeoutLocked(state)
        processReadBufferLocked(state)
    }

    private func ensureReceiveLocked(_ state: ConnState) {
        guard state.phase != .closed, !state.cancelFlag.cancelled, !state.receiveInFlight, !state.eof else { return }
        state.receiveInFlight = true
        state.conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self, weak state] data, _, isComplete, error in
            guard let self, let state else { return }
            state.receiveInFlight = false
            guard state.phase != .closed, !state.cancelFlag.cancelled else { return }
            if state.generation != self.runGeneration || !self.shouldRun {
                if state.phase == .reading { self.failReadingLocked(state, 503, "CI worker stopped") }
                else { self.closeConnectionLocked(state) }
                return
            }
            if let data, !data.isEmpty {
                if self.totalBufferedBytes + self.queuedPayloadBytes + data.count > Self.maxInboundAndQueuedBytes {
                    if state.phase == .reading { self.failReadingLocked(state, 503, "Server buffer capacity exceeded", retryable: true) }
                    else { self.closeConnectionLocked(state) }
                    return
                }
                state.buffer.append(data)
                self.totalBufferedBytes += data.count
                state.bufferedAccounted += data.count
            }
            if isComplete || error != nil {
                state.eof = true
                if state.phase == .reading {
                    if error == nil && !state.buffer.isEmpty { self.processReadBufferLocked(state) }
                    if state.phase == .reading { self.closeConnectionLocked(state) }
                } else if state.streaming || self.queuedJobList[state.connID] != nil || self.backgroundJob?.state === state {
                    self.closeConnectionLocked(state)
                }
                return
            }
            if state.phase == .reading {
                self.processReadBufferLocked(state)
            } else if state.streaming || self.queuedJobList[state.connID] != nil {
                if state.buffer.count > Self.maxRequestBytes + Self.maxHeaderBytes {
                    self.closeConnectionLocked(state)
                } else {
                    self.ensureReceiveLocked(state)
                }
            }
        }
    }

    private func processReadBufferLocked(_ state: ConnState) {
        guard state.phase == .reading else { return }
        guard checkPathLocked(state) else { return }
        if state.activePut != nil { feedActivePutLocked(state); return }
        if state.buffer.isEmpty { ensureReceiveLocked(state); return }
        switch self.parseHTTPHead(state.buffer) {
        case .needMoreHeaders:
            ensureReceiveLocked(state)
        case .invalid(let status, let msg, let isHead):
            failReadingLocked(state, status, msg, suppressBody: isHead)
        case .head(let head, let headerEnd):
            if networkMode {
                guard isAuthorized(head.headers) else { failReadingLocked(state, 401, "Unauthorized"); return }
                state.networkAuthorized = true
            }
            if head.method == "PUT" && head.route.hasPrefix("/cas/") {
                beginCASPutLocked(head, headerEnd: headerEnd, state: state)
                return
            }
            if head.contentLength > Self.maxRequestBytes {
                failReadingLocked(state, 413, "Request too large")
                return
            }
            let totalNeeded = headerEnd + head.contentLength
            if state.buffer.count < totalNeeded {
                if head.wantsContinue && !state.sentContinue {
                    state.sentContinue = true
                    state.conn.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8), completion: .idempotent)
                }
                ensureReceiveLocked(state)
                return
            }
            let body = state.buffer.subdata(in: headerEnd..<totalNeeded)
            consumeBufferLocked(state, count: totalNeeded)
            state.readTimeout?.cancel(); state.readTimeout = nil
            state.phase = .busy
            let req = HTTPRequest(method: head.method, path: head.path, route: head.route, headers: head.headers, body: body, keepAlive: head.keepAlive)
            self.dispatch(req, state: state)
        }
    }

    private func beginCASPutLocked(_ head: HTTPHead, headerEnd: Int, state: ConnState) {
        guard isAuthorized(head.headers) else {
            failReadingLocked(state, 401, "Unauthorized: missing or invalid Bearer token"); return
        }
        if ciOnceMode {
            failReadingLocked(state, 403, "CAS writes are disabled in single-use swift mode"); return
        }
        guard !reserved else {
            failReadingLocked(state, 409, "CI worker reserved for the current job"); return
        }
        let digest = String(head.route.dropFirst("/cas/".count))
        guard Self.isValidSHA256(digest) else {
            failReadingLocked(state, 400, "Invalid CAS sha256 digest"); return
        }
        guard head.contentLength <= Self.maxCASBytes else {
            failReadingLocked(state, 413, "CAS object exceeds 64 MiB limit"); return
        }
        let casFD = openCASDirFD(create: true)
        guard casFD >= 0 else {
            failReadingLocked(state, 500, "Failed to prepare CAS directory"); return
        }
        let tempName = ".tmp-" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let fd = openat(casFD, tempName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            close(casFD)
            failReadingLocked(state, 500, "Failed to create CAS temp file"); return
        }
        consumeBufferLocked(state, count: headerEnd)
        if head.wantsContinue && state.buffer.count < head.contentLength {
            state.sentContinue = true
            state.conn.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8), completion: .idempotent)
        }
        defer { refreshCandidate() }
        state.activePut = ActivePut(digest: digest, tempName: tempName, expectedLength: head.contentLength, keepAlive: head.keepAlive, dirFD: casFD, fd: fd)
        armReadTimeoutLocked(state)
        feedActivePutLocked(state)
    }

    private func feedActivePutLocked(_ state: ConnState) {
        guard let put = state.activePut else { return }
        let remaining = put.expectedLength - put.written
        if remaining > 0 && !state.buffer.isEmpty {
            let take = min(remaining, state.buffer.count)
            let ok: Bool = state.buffer.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return true }
                var off = 0
                while off < take {
                    let n = Darwin.write(put.fd, base.advanced(by: off), take - off)
                    if n < 0 { if errno == EINTR { continue }; return false }
                    if n == 0 { return false }
                    CC_SHA256_Update(&put.shaCtx, base.advanced(by: off), CC_LONG(n))
                    off += n
                }
                return true
            }
            guard ok else { failReadingLocked(state, 500, "Failed writing CAS object"); return }
            put.written += take
            consumeBufferLocked(state, count: take)
            armReadTimeoutLocked(state)
        }
        if put.written < put.expectedLength { ensureReceiveLocked(state); return }
        state.activePut = nil
        refreshCandidate()
        state.readTimeout?.cancel(); state.readTimeout = nil
        state.phase = .busy
        var digestBytes = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256_Final(&digestBytes, &put.shaCtx)
        if digestBytes.map({ String(format: "%02x", $0) }).joined() != put.digest {
            put.abortAndCleanup()
            self.sendJSON(400, ["ok": false, "error": "SHA-256 digest mismatch"], on: state.conn, connID: state.connID, keepAlive: put.keepAlive)
            return
        }
        guard fchmod(put.fd, 0o755) == 0 else {
            put.abortAndCleanup()
            self.sendJSON(500, ["ok": false, "error": "Failed setting CAS permissions"], on: state.conn, connID: state.connID, keepAlive: false)
            return
        }
        let closeRc = close(put.fd); put.fd = -1
        var exSt = stat()
        let existed = (fstatat(put.dirFD, put.digest, &exSt, AT_SYMLINK_NOFOLLOW) == 0 && (exSt.st_mode & S_IFMT) == S_IFREG)
        guard checkPathLocked(state) else { put.abortAndCleanup(); return }
        let renameRc = (closeRc == 0) ? renameat(put.dirFD, put.tempName, put.dirFD, put.digest) : -1
        if renameRc != 0 { _ = unlinkat(put.dirFD, put.tempName, 0) }
        close(put.dirFD); put.dirFD = -1
        guard renameRc == 0 else {
            self.sendJSON(500, ["ok": false, "error": "Failed committing CAS object"], on: state.conn, connID: state.connID, keepAlive: false)
            return
        }
        self.sendJSON(existed ? 200 : 201, [
            "ok": true, "sha256": put.digest, "path": "/Documents/CI/immutable/cas/\(put.digest)", "size": put.expectedLength
        ], on: state.conn, connID: state.connID, keepAlive: put.keepAlive)
    }

    private func checkPathLocked(_ state: ConnState, update: NWPath? = nil) -> Bool {
        guard networkMode else { return true }
        guard case let .network(local, peer) = binding, let interface = boundInterface,
              let path = update ?? state.conn.currentPath, path.status == .satisfied,
              path.availableInterfaces == [interface], path.usesInterfaceType(interface.type),
              Self.activeInterface(local, on: path) == interface,
              case let .hostPort(.ipv4(source), port) = path.localEndpoint, port.rawValue == Self.port,
              source.rawValue == local, source.interface == nil || source.interface == interface,
              case let .hostPort(.ipv4(remote), _) = path.remoteEndpoint, remote.rawValue == peer,
              remote.interface == nil || remote.interface == interface else {
            stopNetworkLocked(); return false
        }
        return true
    }

    private func handle(_ conn: NWConnection, generation: UInt64) {
        if generation != self.runGeneration || self.activeConnections.count >= Self.maxActiveConnections {
            conn.cancel(); return
        }
        if case let .network(_, peer) = binding {
            guard case let .hostPort(.ipv4(remote), _) = conn.endpoint, remote.rawValue == peer,
                  activeConnections.count < Self.maxNormalConnections else { conn.cancel(); return }
        }
        let state = ConnState(conn: conn, generation: generation)
        activeConnections[state.connID] = state
        if networkMode {
            armReadTimeoutLocked(state)
            conn.pathUpdateHandler = { [weak self, weak state] path in
                guard let self, let state, state.phase != .closed else { return }
                _ = self.checkPathLocked(state, update: path)
            }
            conn.viabilityUpdateHandler = { [weak self, weak state] viable in
                guard let self, let state, !viable else { return }
                self.closeConnectionLocked(state)
            }
        }
        conn.stateUpdateHandler = { [weak self, weak state] cs in
            if let self, let state, self.networkMode, state.phase != .closed {
                switch cs {
                case .ready: self.startReadingNextRequestLocked(state)
                case .waiting: self.stopNetworkLocked()
                default: break
                }
            }
            if case .failed = cs, let self, let state { self.closeConnectionLocked(state) }
            else if case .cancelled = cs, let self, let state { self.closeConnectionLocked(state) }
        }
        conn.start(queue: queue)
        if networkMode { return }
        if self.activeConnections.count > Self.maxNormalConnections {
            state.phase = .busy
            sendJSON(503, ["ok": false, "pre_dispatch": true, "retryable": true, "error": "Too many concurrent connections"], on: conn, connID: state.connID, keepAlive: false)
            return
        }
        startReadingNextRequestLocked(state)
    }

    private struct HTTPHead {
        let method, path, route: String
        let headers: [String: String]
        let contentLength: Int
        let keepAlive, wantsContinue: Bool
    }

    private struct HTTPRequest {
        let method, path, route: String
        let headers: [String: String]
        let body: Data
        let keepAlive: Bool
    }

    private enum HeadParseResult {
        case needMoreHeaders
        case head(HTTPHead, headerEnd: Int)
        case invalid(Int, String, isHead: Bool = false)
    }

    private func parseHTTPHead(_ data: Data) -> HeadParseResult {
        guard let sep = data.range(of: Data("\r\n\r\n".utf8)) else {
            if data.count > Self.maxHeaderBytes { return .invalid(431, "Headers too large") }
            return .needMoreHeaders
        }
        if sep.lowerBound > Self.maxHeaderBytes {
            return .invalid(431, "Headers too large")
        }
        let headerData = data[..<sep.lowerBound]
        guard let headerStr = String(data: headerData, encoding: .utf8) else {
            return .invalid(400, "Malformed HTTP headers")
        }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return .invalid(400, "Empty request line") }
        let parts = first.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0" else {
            return .invalid(400, "Malformed request line")
        }
        let method = String(parts[0])
        let path = String(parts[1])
        let httpVersion = String(parts[2])
        if method != "GET" && method != "POST" && method != "HEAD" && method != "PUT" {
            return .invalid(405, "Method not allowed")
        }
        let isHead = (method == "HEAD")

        var headers: [String: String] = [:]
        var contentLength = 0
        let singleValueHeaders: Set<String> = ["content-length", "host", "authorization", "content-type"]
        for line in lines.dropFirst() {
            guard !line.isEmpty, let colon = line.firstIndex(of: ":") else {
                return .invalid(400, "Malformed HTTP header line", isHead: isHead)
            }
            let rawKey = line[..<colon]
            guard !rawKey.isEmpty, rawKey.allSatisfy(Self.isHTTPTokenChar) else {
                return .invalid(400, "Invalid HTTP header name", isHead: isHead)
            }
            let key = String(rawKey).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if singleValueHeaders.contains(key) && headers[key] != nil {
                return .invalid(400, "Duplicate \(key) header", isHead: isHead)
            }
            headers[key] = (key == "connection" && headers[key] != nil) ? (headers[key]! + "," + val) : val
        }
        if httpVersion == "HTTP/1.1" && headers["host"] == nil {
            return .invalid(400, "Missing Host header", isHead: isHead)
        }
        if headers["origin"] != nil {
            return .invalid(403, "Cross-origin requests are forbidden", isHead: isHead)
        }
        if headers["transfer-encoding"] != nil {
            return .invalid(501, "Transfer-Encoding is not supported", isHead: isHead)
        }
        if let clStr = headers["content-length"] {
            guard !clStr.isEmpty, clStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let parsed = Int(clStr), parsed >= 0 else {
                return .invalid(400, "Invalid Content-Length", isHead: isHead)
            }
            contentLength = parsed
        }
        if (method == "GET" || method == "HEAD") && contentLength > 0 {
            return .invalid(400, "\(method) cannot have a request body", isHead: isHead)
        }
        let connTokens = (headers["connection"] ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
        let keepAlive = connTokens.contains("close") ? false : (httpVersion == "HTTP/1.1" || connTokens.contains("keep-alive"))
        let route = path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? path
        let wantsContinue = headers["expect"]?.lowercased().contains("100-continue") == true
        return .head(HTTPHead(method: method, path: path, route: route, headers: headers, contentLength: contentLength, keepAlive: keepAlive, wantsContinue: wantsContinue), headerEnd: sep.upperBound)
    }

    private static func isHTTPTokenChar(_ c: Character) -> Bool {
        guard let ascii = c.asciiValue else { return false }
        if (ascii >= 0x30 && ascii <= 0x39) || (ascii >= 0x41 && ascii <= 0x5A) || (ascii >= 0x61 && ascii <= 0x7A) {
            return true
        }
        switch ascii {
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
            return true
        default:
            return false
        }
    }

    private func sendJSON(_ status: Int, _ obj: [String: Any], on conn: NWConnection, connID: ObjectIdentifier? = nil, keepAlive: Bool? = nil) {
        let body = (try? JSONSerialization.data(withJSONObject: obj, options: [])) ?? Data("{}".utf8)
        sendRawJSON(status, body: body, on: conn, connID: connID, keepAlive: keepAlive)
    }

    private func sendRawJSON(_ status: Int, body: Data, on conn: NWConnection, connID: ObjectIdentifier? = nil, keepAlive: Bool? = nil, contentType: String? = "application/json", headContentLength: Int? = nil) {
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 201: reason = "Created"
        case 400: reason = "Bad Request"
        case 401: reason = "Unauthorized"
        case 403: reason = "Forbidden"
        case 404: reason = "Not Found"
        case 405: reason = "Method Not Allowed"
        case 408: reason = "Request Timeout"
        case 409: reason = "Conflict"
        case 413: reason = "Payload Too Large"
        case 415: reason = "Unsupported Media Type"
        case 429: reason = "Too Many Requests"
        case 431: reason = "Request Header Fields Too Large"
        case 500: reason = "Internal Server Error"
        case 501: reason = "Not Implemented"
        case 503: reason = "Service Unavailable"
        case 504: reason = "Gateway Timeout"
        default: reason = "Error"
        }
        let runOnQueue = {
            let key = connID ?? ObjectIdentifier(conn)
            let st = self.activeConnections[key]
            if let st, st.phase == .closed || st.cancelFlag.cancelled { return }
            let allowByStatus = status != 401 && status != 408 && status != 413 && status != 431 && status != 501
            let wantKA = keepAlive ?? ((st?.currentKeepAlive ?? false) && allowByStatus)
            let effectiveKA = wantKA && st != nil && !(st?.eof ?? true) && st?.generation == self.runGeneration && self.shouldRun
            var header = "HTTP/1.1 \(status) \(reason)\r\n"
            if let contentType { header += "Content-Type: \(contentType)\r\n" }
            if !self.cacheEpoch.isEmpty && (!self.networkMode || st?.networkAuthorized == true) {
                header += "X-CI-Cache-Epoch: \(self.cacheEpoch)\r\n"
            }
            header += "Content-Length: \(headContentLength ?? body.count)\r\nConnection: \(effectiveKA ? "keep-alive" : "close")\r\n\r\n"
            var resp = Data(header.utf8)
            if headContentLength == nil { resp.append(body) }
            self.sendPreparedLocked(resp, on: conn, connID: key, state: st, keepAlive: effectiveKA)
        }
        if DispatchQueue.getSpecific(key: Self.queueKey) != nil { runOnQueue() }
        else { self.queue.async(execute: runOnQueue) }
    }

    private func signalOutboundWaiters() {
        outboundCond.lock()
        outboundSignalGen &+= 1
        outboundCond.broadcast()
        outboundCond.unlock()
    }

    private func sendPreparedLocked(_ resp: Data, on conn: NWConnection, connID: ObjectIdentifier, state: ConnState?, keepAlive: Bool, partSent: DispatchSemaphore? = nil) {
        let respBytes = resp.count
        var finished = false
        var timeoutItem: DispatchWorkItem?
        self.totalOutboundBytes += respBytes

        let completeSend: (Bool) -> Void = { [weak self] canKeepOpen in
            guard !finished else { return }
            finished = true
            timeoutItem?.cancel(); timeoutItem = nil
            defer { partSent?.signal() }
            guard let self else { conn.cancel(); return }
            self.activeSendFinishers.removeValue(forKey: connID)
            if partSent == nil, let job = self.backgroundJob, job.state === state {
                let success = canKeepOpen && job.passed && !job.cancelFlag.cancelled
                self.endBackground(success, success ? "CI job completed." : "CI job or response failed.")
            }
            self.totalOutboundBytes = max(0, self.totalOutboundBytes - respBytes)
            self.signalOutboundWaiters()
            if canKeepOpen, keepAlive, let state,
               state.phase != .closed, !state.cancelFlag.cancelled, !state.eof,
               state.generation == self.runGeneration, self.shouldRun {
                if partSent == nil { self.startReadingNextRequestLocked(state) }
            } else if let state {
                self.closeConnectionLocked(state)
            } else {
                self.activeConnections.removeValue(forKey: connID)
                conn.cancel()
            }
        }

        let work = DispatchWorkItem { completeSend(false) }
        timeoutItem = work
        self.activeSendFinishers[connID] = { completeSend(false) }
        self.queue.asyncAfter(deadline: .now() + Self.sendTimeoutSec, execute: work)

        conn.send(content: resp, completion: .contentProcessed { [weak self] sendErr in
            guard let self else { conn.cancel(); return }
            self.queue.async { completeSend(sendErr == nil) }
        })
    }

    private func canonicalizePath(_ rawPath: String) -> String? {
        guard !rawPath.isEmpty, !rawPath.contains("\0") else { return nil }
        let fm = FileManager.default
        let standardized = URL(fileURLWithPath: rawPath).standardizedFileURL
        if fm.fileExists(atPath: standardized.path) {
            return standardized.resolvingSymlinksInPath().path
        }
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

    private static func argPathCandidates(_ arg: String) -> [String] {
        var out: [String] = [arg]
        if let eqIdx = arg.firstIndex(of: "=") {
            let rhs = String(arg[arg.index(after: eqIdx)...])
            if !rhs.isEmpty { out.append(rhs) }
        }
        if arg.hasPrefix("-"), arg.count > 2 {
            if let docRange = arg.range(of: "/Documents") {
                let sub = String(arg[docRange.lowerBound...])
                if sub != arg { out.append(sub) }
            }
            if let upRange = arg.range(of: "../") {
                let sub = String(arg[upRange.lowerBound...])
                if sub != arg { out.append(sub) }
            }
        }
        return out
    }

    private func jobWorkspaceRoot(_ canonical: String, jobsRoot: String) -> String? {
        guard isWithin(canonical, root: jobsRoot), canonical != jobsRoot else { return nil }
        let rel = String(canonical.dropFirst(jobsRoot.count + 1))
        guard let first = rel.split(separator: "/", maxSplits: 1).first, !first.isEmpty else { return nil }
        return jobsRoot + "/" + String(first)
    }

    private func violatesJobsContainment(_ canonical: String, ownJobDir: String?, jobsRoot: String) -> Bool {
        guard isWithin(canonical, root: jobsRoot) else { return false }
        if let ownJobDir, isWithin(canonical, root: ownJobDir) {
            return false
        }
        return true
    }

    private func inspectArgCandidate(
        _ cand: String,
        cwdPath: String,
        ownJobDir: String?,
        ciRoot: String,
        immutableRoot: String,
        jobsRoot: String,
        macAppsRoot: String,
        supportCanonical: String,
        usesSharedMutable: inout Bool
    ) -> String? {
        if cand.contains("\0") {
            return "Argument contains NUL byte"
        }
        if cand == "/Documents" || cand.hasPrefix("/Documents/") {
            guard let resolved = resolveContainedPath(cand, allowedRoots: [ciRoot, macAppsRoot]) else {
                return "Argument path escapes Documents/CI or Documents/Mac Apps"
            }
            if violatesJobsContainment(resolved, ownJobDir: ownJobDir, jobsRoot: jobsRoot) {
                return "Argument path escapes current job workspace into jobs root or another job directory"
            }
            if isSharedMutableCIPath(resolved, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot) {
                usesSharedMutable = true
            }
            return nil
        }
        if cand.hasPrefix("/") {
            guard let canonical = canonicalizePath(cand) else { return nil }
            if isWithin(canonical, root: supportCanonical) {
                return "Argument path escapes into protected CIWorker state"
            }
            if violatesJobsContainment(canonical, ownJobDir: ownJobDir, jobsRoot: jobsRoot) {
                return "Argument path escapes current job workspace into jobs root or another job directory"
            }
            if isSharedMutableCIPath(canonical, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot) {
                usesSharedMutable = true
            }
            return nil
        }
        let relComps = cand.split(separator: "/").filter { $0 != "." }
        var existsOnDisk = false
        if let firstComp = relComps.first {
            var firstSt = stat()
            existsOnDisk = (lstat(cwdPath + "/" + String(firstComp), &firstSt) == 0)
        }
        if relComps.contains("..") || existsOnDisk {
            guard let resolved = canonicalizePath(cwdPath + "/" + cand) else {
                return "Relative argument path cannot be canonicalized"
            }
            if isWithin(resolved, root: supportCanonical) ||
                (!isWithin(resolved, root: ciRoot) && !isWithin(resolved, root: macAppsRoot)) {
                return "Relative argument path escapes Documents/CI or Documents/Mac Apps"
            }
            if violatesJobsContainment(resolved, ownJobDir: ownJobDir, jobsRoot: jobsRoot) {
                return "Relative argument path escapes current job workspace into jobs root or another job directory"
            }
            if isSharedMutableCIPath(resolved, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot) {
                usesSharedMutable = true
            }
        }
        return nil
    }

    private func isSharedMutableCIPath(_ canonical: String, ciRoot: String, immutableRoot: String, jobsRoot: String) -> Bool {
        guard isWithin(canonical, root: ciRoot) else { return false }
        if isWithin(canonical, root: immutableRoot) || isWithin(canonical, root: jobsRoot) {
            return false
        }
        return true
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
              let supportCanonical = canonicalizePath(supportRootURL.path) else { return nil }
        if isWithin(canonical, root: supportCanonical) { return nil }
        for root in allowedRoots {
            if isWithin(canonical, root: root) {
                return canonical
            }
        }
        return nil
    }

    private func availabilityError() -> [String: Any]? {
        if henge_tl_ci_wedged() != 0 {
            return ["ok": false, "wedged": true, "error": "CI worker wedged after a timed-out or orphaned guest thread; relaunch iDream"]
        }
        if henge_tl_ci_jit_available() == 0 {
            let owner = henge_tl_ci_jit_owner_name().map { String(cString: $0) } ?? "other"
            return ["ok": false, "pre_dispatch": true, "jit_owner": owner, "error": "JIT region is currently owned by \(owner); relaunch iDream for CI"]
        }
        if henge_tl_ci_jit_total() == 0 || !(JITBootstrap.prewarmed || JITBootstrap.isLive) {
            return ["ok": false, "pre_dispatch": true, "retryable": true, "error": "JIT prewarm not ready yet"]
        }
        return nil
    }

    private func dispatch(_ req: HTTPRequest, state: ConnState) {
        let conn = state.conn, connID = state.connID, cancelFlag = state.cancelFlag, generation = state.generation
        let route = req.route
        state.currentKeepAlive = req.keepAlive
        if req.method == "HEAD" && ciOnceMode {
            sendRawJSON(403, body: Data(), on: conn, connID: connID, keepAlive: false, contentType: nil, headContentLength: 0); return
        }
        if req.method == "HEAD" && route.hasPrefix("/cas/") {
            guard isAuthorized(req.headers) else {
                sendRawJSON(401, body: Data(), on: conn, connID: connID, keepAlive: false, contentType: nil, headContentLength: 0); return
            }
            let digest = String(route.dropFirst("/cas/".count))
            guard Self.isValidSHA256(digest) else {
                sendRawJSON(400, body: Data(), on: conn, connID: connID, keepAlive: false, contentType: nil, headContentLength: 0); return
            }
            let casFD = openCASDirFD(create: false)
            var st = stat()
            let found = casFD >= 0 && fstatat(casFD, digest, &st, AT_SYMLINK_NOFOLLOW) == 0 && (st.st_mode & S_IFMT) == S_IFREG
            if casFD >= 0 { close(casFD) }
            if found {
                sendRawJSON(200, body: Data(), on: conn, connID: connID, keepAlive: req.keepAlive, contentType: "application/octet-stream", headContentLength: Int(st.st_size))
            } else {
                sendRawJSON(404, body: Data(), on: conn, connID: connID, keepAlive: req.keepAlive, contentType: nil, headContentLength: 0)
            }
            return
        }
        if req.method == "HEAD" {
            sendRawJSON(404, body: Data(), on: conn, connID: connID, keepAlive: req.keepAlive, contentType: nil, headContentLength: 0); return
        }
        if req.method == "GET" && route == "/health" {
            let jitUsed = Int(henge_tl_ci_jit_used())
            let jitTotal = Int(henge_tl_ci_jit_total())
            let jitRemaining = max(0, jitTotal - jitUsed)
            let jitAvailable = henge_tl_ci_jit_available() != 0
            let jitOwner = henge_tl_ci_jit_owner_name().map { String(cString: $0) } ?? "unknown"
            let jitReady = jitTotal > 0 && jitAvailable && (JITBootstrap.prewarmed || JITBootstrap.isLive)
            let wedged = henge_tl_ci_wedged() != 0
            let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? ""
            let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
            var payload: [String: Any] = [
                "ok": !wedged && jitAvailable,
                "wedged": wedged,
                "auth_required": true,
                "cache_epoch": cacheEpoch,
                "device": HengeLog.deviceModel,
                "version": version,
                "build": build,
                "uptime_sec": Int(CFAbsoluteTimeGetCurrent() - startTime),
                "jit_ready": jitReady,
                "jit_owner": jitOwner,
                "jit_mode": Int(henge_tl_ci_jit_mode()),
                "jit_used_bytes": jitUsed,
                "jit_total_bytes": jitTotal,
                "jit_remaining_bytes": jitRemaining,
                "arena_low": jitTotal > 0 && jitRemaining < Self.arenaLowThresholdBytes,
                "loaded_images": Int(henge_tl_ci_loaded_images()),
                "tlv_images": Int(henge_tl_ci_tlv_images()),
                "rx_cache_entries": Int(henge_tl_ci_rx_cache_entries()),
                "jobs_run": Int(henge_tl_ci_jobs_run()),
                "guest_keys_reclaimed": Int(henge_tl_ci_keys_reclaimed()),
                "in_flight": (activeJobs > 0 || henge_tl_ci_in_flight() != 0),
                "active_jobs": activeJobs,
                "ci_mode": ciOnceMode ? "swift" : "pool",
                "consumed": ciOnceMode ? swiftConsumed : false,
                "max_parallel": ciOnceMode ? 1 : Self.maxParallelSlots,
                "queued_jobs": queuedJobs,
                "queued_payload_bytes": queuedPayloadBytes,
                "outbound_response_bytes": totalOutboundBytes,
                "mutable_epoch": mutableEpoch,
                "boot_id": bootID,
                "active_connections": activeConnections.count
            ]
            if isAuthorized(req.headers) {
                payload["documents"] = docsURL.path
            }
            sendJSON((wedged || !jitAvailable) ? 503 : 200, payload, on: conn, connID: connID)
            return
        }
        if req.method == "POST" && route == "/fence" {
            guard isAuthorized(req.headers) else {
                sendJSON(401, ["ok": false, "error": "Unauthorized: missing or invalid Bearer token"], on: conn, connID: connID)
                return
            }
            guard !reserved else {
                sendJSON(409, ["ok": false, "pre_dispatch": true, "error": "CI worker reserved for the current job"], on: conn, connID: connID)
                return
            }
            if ciOnceMode {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Fence is disabled in single-use swift mode"], on: conn, connID: connID)
                return
            }
            let wedged = henge_tl_ci_wedged() != 0
            let jitAvailable = henge_tl_ci_jit_available() != 0
            let inFlight = (activeJobs > 0 || henge_tl_ci_in_flight() != 0)
            if wedged || !jitAvailable || inFlight || queuedJobs > 0 {
                sendJSON(503, [
                    "ok": false,
                    "wedged": wedged,
                    "in_flight": inFlight,
                    "queued_jobs": queuedJobs,
                    "mutable_epoch": mutableEpoch,
                    "error": "Worker is not idle or is wedged; cannot advance mutable fence"
                ], on: conn, connID: connID)
                return
            }
            mutableEpoch &+= 1
            if mutableEpoch == 0 { mutableEpoch = 1 }
            sendJSON(200, [
                "ok": true,
                "wedged": false,
                "in_flight": false,
                "queued_jobs": 0,
                "mutable_epoch": mutableEpoch
            ], on: conn, connID: connID)
            return
        }
        if req.method == "POST" && (route == "/run" || route == "/batch") {
            guard isAuthorized(req.headers) else {
                sendJSON(401, ["ok": false, "pre_dispatch": true, "error": "Unauthorized: missing or invalid Bearer token"], on: conn, connID: connID)
                return
            }
            guard !reserved else {
                sendJSON(409, ["ok": false, "pre_dispatch": true, "error": "CI worker reserved for the current job"], on: conn, connID: connID)
                return
            }
            if ciOnceMode && route == "/batch" {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Batch execution is disabled in single-use swift mode"], on: conn, connID: connID); return
            }
            let ct = req.headers["content-type"]?.lowercased() ?? ""
            guard ct.hasPrefix("application/json") else {
                sendJSON(415, ["ok": false, "pre_dispatch": true, "error": "Content-Type must be application/json"], on: conn, connID: connID)
                return
            }
            if let error = availabilityError() {
                sendJSON(503, error, on: conn, connID: connID)
                return
            }
            if queuedJobs >= Self.maxQueuedJobs {
                sendJSON(429, ["ok": false, "pre_dispatch": true, "retryable": true, "queue_full": true, "error": "CI worker queue full (max \(Self.maxQueuedJobs) pending jobs)"], on: conn, connID: connID)
                return
            }
            guard let json = (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] else {
                sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid JSON body"], on: conn, connID: connID)
                return
            }
            if ciOnceMode, let rawBoot = json["expected_boot_id"], !(rawBoot is NSNull) {
                guard let expectedBoot = rawBoot as? String, !expectedBoot.isEmpty else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid 'expected_boot_id' in JSON body"], on: conn, connID: connID); return
                }
                if expectedBoot != self.bootID {
                    sendJSON(409, ["ok": false, "pre_dispatch": true, "stale_boot_id": true, "boot_id": self.bootID, "error": "Stale expected_boot_id"], on: conn, connID: connID); return
                }
            }
            if ciOnceMode && swiftConsumed {
                sendJSON(409, ["ok": false, "pre_dispatch": true, "consumed": true, "error": "Single-use swift worker already consumed; relaunch required"], on: conn, connID: connID); return
            }
            var commands = [json]
            var batchTimeout: TimeInterval?
            var failFast = false
            var parallelism = 1
            if route == "/batch" {
                let fast = json["fail_fast"] ?? false
                let budget = json["batch_timeout_sec"] ?? 120
                let parallel = json["max_parallel"] ?? 1
                guard let items = json["commands"] as? [[String: Any]], (1...64).contains(items.count),
                      let flag = fast as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(),
                      let seconds = budget as? NSNumber, CFGetTypeID(seconds) != CFBooleanGetTypeID(),
                      let jobs = parallel as? NSNumber, CFGetTypeID(jobs) != CFBooleanGetTypeID(), let requested = parallel as? Int else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid batch"], on: conn, connID: connID)
                    return
                }
                commands = items
                failFast = flag.boolValue
                parallelism = min(max(requested, 1), Self.maxParallelSlots)
                batchTimeout = min(600, max(1, seconds.doubleValue))
            }
            var specs: [RunSpec] = []
            var seen = Set<String>()
            var jobPayloadBytes = 0
            for command in commands {
                guard let spec = parseRunSpec(command, seen: &seen, payloadBytes: &jobPayloadBytes) else { return }
                specs.append(spec)
            }
            let reqQueueTimeout = (json["queue_timeout_sec"] as? Int).map { min(max($0, 1), Self.maxQueueTimeoutSec) }
                ?? min(60, Int(batchTimeout ?? Double(specs[0].reqTimeout)))
            if cancelFlag.cancelled || self.runGeneration != generation || !self.shouldRun {
                self.closeConnectionLocked(state)
                return
            }
            if ciOnceMode {
                if swiftConsumed {
                    sendJSON(409, ["ok": false, "pre_dispatch": true, "consumed": true, "error": "Single-use swift worker already consumed; relaunch required"], on: conn, connID: connID); return
                }
                swiftConsumed = true
            }

            let job = QueuedJob(state: state, specs: specs, payloadBytes: jobPayloadBytes,
                                queueTimeout: reqQueueTimeout, batchTimeout: batchTimeout, failFast: failFast, parallel: parallelism)
            activeJobWorkspaces.formUnion(seen)
            queuedJobs += 1
            refreshCandidate()
            queuedPayloadBytes += jobPayloadBytes
            queuedJobList[connID] = job
            pendingQueue.append(job)

            let expiryTimer = DispatchSource.makeTimerSource(queue: self.queue)
            expiryTimer.schedule(deadline: .now() + .seconds(reqQueueTimeout))
            expiryTimer.setEventHandler { [weak self, weak job] in
                guard let self, let job else { return }
                self.cancelQueuedJobLocked(job, expired: true)
            }
            job.expiryTimer = expiryTimer
            expiryTimer.resume()
            ensureReceiveLocked(state)

            let maxDrainers = ciOnceMode ? 1 : Self.maxParallelSlots
            if execDrainers < maxDrainers {
                execDrainers += 1
                execQueue.async { [weak self] in
                    self?.drainExecQueue()
                }
            }
            return
        }
        sendJSON(404, ["ok": false, "pre_dispatch": true, "error": "Unknown endpoint"], on: conn, connID: connID)

        func parseRunSpec(_ json: [String: Any], seen: inout Set<String>, payloadBytes: inout Int) -> RunSpec? {
            guard let rawPath = json["path"] as? String, !rawPath.isEmpty else {
                sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Missing 'path' in JSON body"], on: conn, connID: connID)
                return nil
            }

            try? FileManager.default.createDirectory(at: ciRootURL, withIntermediateDirectories: true)
            guard let ciRoot = canonicalizePath(ciRootURL.path),
                  let immutableRoot = canonicalizePath(ciRootURL.appendingPathComponent("immutable", isDirectory: true).path),
                  let jobsRoot = canonicalizePath(ciRootURL.appendingPathComponent("jobs", isDirectory: true).path),
                  let macAppsRoot = canonicalizePath(docsURL.appendingPathComponent("Mac Apps").path),
                  let supportCanonical = canonicalizePath(supportRootURL.path) else {
                sendJSON(500, ["ok": false, "pre_dispatch": true, "error": "Failed to resolve sandbox roots"], on: conn, connID: connID)
                return nil
            }
            let explicitCwd = json["cwd"] as? String
            let defaultIsolatedCwd = "/Documents/CI/jobs/\(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased())"
            let rawCwd = (explicitCwd?.isEmpty == false) ? explicitCwd! : defaultIsolatedCwd
            guard let cwdPath = resolveContainedPath(rawCwd, allowedRoots: [ciRoot]) else {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Working directory must reside inside Documents/CI"], on: conn, connID: connID)
                return nil
            }
            if cwdPath == jobsRoot {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Working directory cannot be the shared Documents/CI/jobs root"], on: conn, connID: connID)
                return nil
            }
            let ownJobDir = jobWorkspaceRoot(cwdPath, jobsRoot: jobsRoot)
            if let ownJobDir, activeJobWorkspaces.contains(ownJobDir) || !seen.insert(ownJobDir).inserted {
                sendJSON(409, [
                    "ok": false,
                    "pre_dispatch": true,
                    "workspace_conflict": true,
                    "error": "Job workspace is already owned by another active or queued request"
                ], on: conn, connID: connID)
                return nil
            }
            var effectiveRawPath = rawPath
            var casEntry: String? = nil
            if rawPath.hasPrefix("cas://") {
                let digest = String(rawPath.dropFirst("cas://".count))
                guard Self.isValidSHA256(digest) else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid cas:// digest"], on: conn, connID: connID)
                    return nil
                }
                casEntry = digest
                effectiveRawPath = "/Documents/CI/immutable/cas/\(digest)"
            } else if !rawPath.contains("\0") {
                let docsPath = docsURL.path
                let cand = rawPath.hasPrefix("/Documents/") ? (docsPath + "/" + String(rawPath.dropFirst("/Documents/".count)))
                    : (rawPath.hasPrefix("/") ? rawPath : (ciRootURL.path + "/" + rawPath))
                let lexical = URL(fileURLWithPath: cand).standardizedFileURL.path
                let casPrefixes = [
                    URL(fileURLWithPath: docsPath + "/CI/immutable/cas").standardizedFileURL.path,
                    (canonicalizePath(docsPath) ?? docsPath) + "/CI/immutable/cas"
                ]
                for pfx in casPrefixes {
                    if lexical == pfx { casEntry = ""; break }
                    if lexical.hasPrefix(pfx + "/") { casEntry = String(lexical.dropFirst(pfx.count + 1)); break }
                }
            }
            if let casEntry {
                let casFD = openCASDirFD(create: false)
                var casSt = stat()
                let valid = casFD >= 0 && !casEntry.isEmpty && !casEntry.contains("/")
                    && fstatat(casFD, casEntry, &casSt, AT_SYMLINK_NOFOLLOW) == 0
                    && (casSt.st_mode & S_IFMT) == S_IFREG
                if casFD >= 0 { close(casFD) }
                guard valid else {
                    sendJSON(404, ["ok": false, "pre_dispatch": true, "error": "CAS binary not found or not a regular file"], on: conn, connID: connID)
                    return nil
                }
            }
            guard let binPath = resolveContainedPath(effectiveRawPath, allowedRoots: [ciRoot, macAppsRoot]) else {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Binary path must reside inside Documents/CI or Documents/Mac Apps"], on: conn, connID: connID)
                return nil
            }
            if violatesJobsContainment(binPath, ownJobDir: ownJobDir, jobsRoot: jobsRoot) {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Binary path cannot reference Documents/CI/jobs root or another job workspace"], on: conn, connID: connID)
                return nil
            }
            var binSt = stat()
            if casEntry == nil && stat(binPath, &binSt) == 0 && (binSt.st_mode & S_IFMT) != S_IFREG {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Binary path must be a regular file"], on: conn, connID: connID)
                return nil
            }
            if ciOnceMode {
                let rawLexical = rawPath.hasPrefix("/Documents/")
                    ? (docsURL.path + "/" + String(rawPath.dropFirst("/Documents/".count)))
                    : (rawPath.hasPrefix("/") ? rawPath : (ciRootURL.path + "/" + rawPath))
                var rawSt = stat()
                guard casEntry == nil,
                      isWithin(binPath, root: immutableRoot),
                      binPath.hasSuffix("/usr/bin/swift-frontend"),
                      lstat(rawLexical, &rawSt) == 0, (rawSt.st_mode & S_IFMT) == S_IFREG,
                      lstat(binPath, &binSt) == 0, (binSt.st_mode & S_IFMT) == S_IFREG else {
                    sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Single-use swift mode only allows regular swift-frontend under Documents/CI/immutable"], on: conn, connID: connID)
                    return nil
                }
                guard ownJobDir != nil else {
                    sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Single-use swift mode requires an isolated job directory under Documents/CI/jobs"], on: conn, connID: connID)
                    return nil
                }
            }

            let rawArgs: [String]
            if let presentArgs = json["args"], !(presentArgs is NSNull) {
                guard let parsedArgs = presentArgs as? [String] else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "'args' must be an array of strings"], on: conn, connID: connID)
                    return nil
                }
                rawArgs = parsedArgs
            } else {
                rawArgs = []
            }
            if rawArgs.count > Self.maxArgsCount {
                sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Too many arguments (max \(Self.maxArgsCount))"], on: conn, connID: connID)
                return nil
            }
            var extraArgs: [String] = []
            extraArgs.reserveCapacity(rawArgs.count)
            var argUsesSharedMutable = false
            for arg in rawArgs {
                for cand in Self.argPathCandidates(arg) {
                    if let errMsg = inspectArgCandidate(
                        cand,
                        cwdPath: cwdPath,
                        ownJobDir: ownJobDir,
                        ciRoot: ciRoot,
                        immutableRoot: immutableRoot,
                        jobsRoot: jobsRoot,
                        macAppsRoot: macAppsRoot,
                        supportCanonical: supportCanonical,
                        usesSharedMutable: &argUsesSharedMutable
                    ) {
                        sendJSON(403, ["ok": false, "pre_dispatch": true, "error": errMsg], on: conn, connID: connID)
                        return nil
                    }
                }
                if arg == "/Documents" || arg.hasPrefix("/Documents/") {
                    guard let resolved = resolveContainedPath(arg, allowedRoots: [ciRoot, macAppsRoot]) else {
                        sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Argument path escapes Documents/CI or Documents/Mac Apps"], on: conn, connID: connID)
                        return nil
                    }
                    extraArgs.append(resolved)
                } else if let eqIdx = arg.firstIndex(of: "=") {
                    let prefix = String(arg[...eqIdx])
                    let rhs = String(arg[arg.index(after: eqIdx)...])
                    if rhs == "/Documents" || rhs.hasPrefix("/Documents/") {
                        guard let resolved = resolveContainedPath(rhs, allowedRoots: [ciRoot, macAppsRoot]) else {
                            sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Argument path escapes Documents/CI or Documents/Mac Apps"], on: conn, connID: connID)
                            return nil
                        }
                        extraArgs.append(prefix + resolved)
                    } else {
                        extraArgs.append(arg)
                    }
                } else {
                    extraArgs.append(arg)
                }
            }

            let envMap: [String: String]
            if let presentEnv = json["env"], !(presentEnv is NSNull) {
                guard let parsedEnv = presentEnv as? [String: String] else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "'env' must be an object mapping strings to strings"], on: conn, connID: connID)
                    return nil
                }
                envMap = parsedEnv
            } else {
                envMap = [:]
            }
            if envMap.count > Self.maxEnvCount {
                sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Too many environment variables (max \(Self.maxEnvCount))"], on: conn, connID: connID)
                return nil
            }
            let stdinB64 = json["stdin_b64"] as? String
            let stdinStr = json["stdin"] as? String
            let rawStdinPath = json["stdin_path"] as? String
            var resolvedStdinPath = ""
            if let rawStdinPath, !rawStdinPath.isEmpty {
                guard let safeIn = resolveContainedPath(rawStdinPath, allowedRoots: [ciRoot]) else {
                    sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "stdin_path must reside inside Documents/CI"], on: conn, connID: connID)
                    return nil
                }
                if violatesJobsContainment(safeIn, ownJobDir: ownJobDir, jobsRoot: jobsRoot) {
                    sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "stdin_path cannot reference Documents/CI/jobs root or another job workspace"], on: conn, connID: connID)
                    return nil
                }
                var inSt = stat()
                if stat(safeIn, &inSt) == 0 && (inSt.st_mode & S_IFMT) != S_IFREG {
                    sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "stdin_path must be a regular file"], on: conn, connID: connID)
                    return nil
                }
                resolvedStdinPath = safeIn
            }
            let stdinData: Data?
            if let stdinB64 {
                guard let decoded = Data(base64Encoded: stdinB64) else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid base64 in stdin_b64"], on: conn, connID: connID)
                    return nil
                }
                stdinData = decoded
            } else if let stdinStr {
                stdinData = Data(stdinStr.utf8)
            } else {
                stdinData = nil
            }

            let reqTimeout = (json["timeout_sec"] as? Int).map { Int32(min(max($0, 1), Int(Self.maxExecTimeoutSec))) }
                ?? Self.defaultExecTimeoutSec
            let wantCleanupCwd = (json["cleanup_cwd"] as? Bool) == true || (explicitCwd == nil || explicitCwd?.isEmpty == true)
            let canCleanupCwd = wantCleanupCwd && isWithin(cwdPath, root: jobsRoot) && cwdPath != jobsRoot

            var usesSharedMutable = argUsesSharedMutable
                || isSharedMutableCIPath(binPath, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot)
                || isSharedMutableCIPath(cwdPath, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot)
                || (!resolvedStdinPath.isEmpty && isSharedMutableCIPath(resolvedStdinPath, ciRoot: ciRoot, immutableRoot: immutableRoot, jobsRoot: jobsRoot))
            for (_, ev) in envMap {
                for cand in Self.argPathCandidates(ev) {
                    if let errMsg = inspectArgCandidate(
                        cand,
                        cwdPath: cwdPath,
                        ownJobDir: ownJobDir,
                        ciRoot: ciRoot,
                        immutableRoot: immutableRoot,
                        jobsRoot: jobsRoot,
                        macAppsRoot: macAppsRoot,
                        supportCanonical: supportCanonical,
                        usesSharedMutable: &usesSharedMutable
                    ) {
                        sendJSON(403, ["ok": false, "pre_dispatch": true, "error": errMsg], on: conn, connID: connID)
                        return nil
                    }
                }
            }

            payloadBytes += (stdinData?.count ?? 0)
                + binPath.utf8.count
                + cwdPath.utf8.count
                + resolvedStdinPath.utf8.count
                + extraArgs.reduce(0) { $0 + $1.utf8.count + 64 }
                + envMap.reduce(0) { $0 + $1.key.utf8.count + $1.value.utf8.count + 96 }
                + 4096
            if self.totalBufferedBytes + self.queuedPayloadBytes + payloadBytes > Self.maxInboundAndQueuedBytes {
                sendJSON(429, [
                    "ok": false,
                    "pre_dispatch": true,
                    "retryable": true,
                    "queue_full": true,
                    "error": "Queued payload memory budget exceeded"
                ], on: conn, connID: connID)
                return nil
            }

            var reqMutableEpoch: UInt64? = nil
            if let rawEpoch = json["mutable_epoch"] {
                guard let num = rawEpoch as? NSNumber,
                      CFGetTypeID(num) != CFBooleanGetTypeID(),
                      num.int64Value > 0 else {
                    sendJSON(400, ["ok": false, "pre_dispatch": true, "error": "Invalid 'mutable_epoch' in JSON body"], on: conn, connID: connID)
                    return nil
                }
                let parsed = num.uint64Value
                if parsed != self.mutableEpoch {
                    sendJSON(409, [
                        "ok": false,
                        "pre_dispatch": true,
                        "stale_epoch": true,
                        "mutable_epoch": self.mutableEpoch,
                        "error": "Stale mutable_epoch; fence has advanced"
                    ], on: conn, connID: connID)
                    return nil
                }
                reqMutableEpoch = parsed
            } else if usesSharedMutable {
                sendJSON(409, [
                    "ok": false,
                    "pre_dispatch": true,
                    "stale_epoch": true,
                    "mutable_epoch": self.mutableEpoch,
                    "error": "Shared mutable /Documents/CI paths require mutable_epoch fence"
                ], on: conn, connID: connID)
                return nil
            }

            if ciOnceMode && usesSharedMutable {
                sendJSON(403, ["ok": false, "pre_dispatch": true, "error": "Single-use swift mode forbids shared mutable paths"], on: conn, connID: connID)
                return nil
            }
            return RunSpec(binPath: binPath, cwdPath: cwdPath, ownedJobDir: ownJobDir, canCleanupCwd: canCleanupCwd,
                           resolvedStdinPath: resolvedStdinPath, reqTimeout: reqTimeout, extraArgs: extraArgs,
                           envMap: envMap, stdinData: stdinData, reqMutableEpoch: reqMutableEpoch, ciOnce: ciOnceMode)
        }
    }

    /// Every running command holds one slot and its cwd, so commands sharing a cwd never overlap.
    private func canClaimLocked(_ spec: RunSpec) -> Bool {
        activeCommandCwds.count < Self.maxParallelSlots && !activeCommandCwds.contains(spec.cwdPath) &&
            totalOutboundBytes + Self.maxSerializedResponseBytes <= Self.maxOutboundJobBytes
    }

    private func claimLocked(_ spec: RunSpec) -> Bool {
        canClaimLocked(spec) && activeCommandCwds.insert(spec.cwdPath).inserted
    }

    private func releaseClaimLocked(_ spec: RunSpec) {
        activeCommandCwds.remove(spec.cwdPath)
        signalOutboundWaiters()
    }

    private func outboundGeneration() -> UInt64 {
        outboundCond.lock()
        defer { outboundCond.unlock() }
        return outboundSignalGen
    }

    private func waitForOutboundSignal(after generation: UInt64, seconds: TimeInterval) {
        outboundCond.lock()
        if outboundSignalGen == generation { _ = outboundCond.wait(until: Date(timeIntervalSinceNow: seconds)) }
        outboundCond.unlock()
    }

    /// Up to `maxParallelSlots` drainers on `execQueue` pull from `pendingQueue` so cancelled/expired jobs release
    /// closures, connections, and path strings immediately without piling up behind a long-running command.
    private func drainExecQueue() {
        while true {
            var nextJob: QueuedJob? = nil
            var rejectStatus = 0
            var rejectBody: [String: Any]? = nil
            var waitSeconds: TimeInterval = 0
            var shouldExit = false

            let beforeGen = self.outboundGeneration()

            self.queue.sync {
                guard !self.pendingQueue.isEmpty else {
                    self.execDrainers -= 1
                    shouldExit = true
                    return
                }
                let position = self.pendingQueue.firstIndex { self.canClaimLocked($0.specs[0]) } ?? 0
                let job = self.pendingQueue[position]
                guard job.phase == .queued else {
                    self.pendingQueue.remove(at: position)
                    return
                }
                let nowNs = DispatchTime.now().uptimeNanoseconds
                let waitedNs = nowNs >= job.enqueueUptimeNs ? (nowNs - job.enqueueUptimeNs) : 0
                let timeoutNs = UInt64(job.reqQueueTimeout) * 1_000_000_000

                if !job.cancelFlag.cancelled &&
                   waitedNs <= timeoutNs &&
                   (job.reqMutableEpoch == nil || job.reqMutableEpoch == self.mutableEpoch) &&
                   self.runGeneration == job.generation && self.shouldRun &&
                   henge_tl_ci_wedged() == 0 &&
                   !self.canClaimLocked(job.specs[0]) {
                    let remNs = timeoutNs > waitedNs ? (timeoutNs - waitedNs) : 1_000_000
                    waitSeconds = min(0.5, max(0.01, Double(remNs) / 1_000_000_000.0))
                    return
                }

                self.pendingQueue.remove(at: position)
                defer { self.refreshCandidate() }
                job.expiryTimer?.cancel()
                job.expiryTimer = nil
                self.queuedJobList.removeValue(forKey: job.connID)
                self.queuedJobs = max(0, self.queuedJobs - 1)

                if job.cancelFlag.cancelled {
                    job.phase = .finished
                    self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                    if let st = self.activeConnections[job.connID] {
                        self.closeConnectionLocked(st)
                    } else {
                        job.conn.cancel()
                    }
                    job.specs.forEach(self.releaseOwnedWorkspaceLocked)
                } else if waitedNs > timeoutNs {
                    job.phase = .finished
                    self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                    job.specs.forEach(self.releaseOwnedWorkspaceLocked)
                    rejectStatus = 504
                    rejectBody = [
                        "ok": false,
                        "pre_dispatch": true,
                        "queue_timed_out": true,
                        "wedged": false,
                        "error": "Job expired in queue after \(Int(waitedNs / 1_000_000_000))s before execution"
                    ]
                    nextJob = job
                } else if let reqEpoch = job.reqMutableEpoch, reqEpoch != self.mutableEpoch {
                    job.phase = .finished
                    self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                    job.specs.forEach(self.releaseOwnedWorkspaceLocked)
                    rejectStatus = 409
                    rejectBody = [
                        "ok": false,
                        "pre_dispatch": true,
                        "stale_epoch": true,
                        "error": "Stale mutable_epoch before job start"
                    ]
                    nextJob = job
                } else if self.runGeneration != job.generation || !self.shouldRun {
                    job.phase = .finished
                    self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                    job.specs.forEach(self.releaseOwnedWorkspaceLocked)
                    rejectStatus = 503
                    rejectBody = [
                        "ok": false,
                        "pre_dispatch": true,
                        "error": "CI worker stopped before job started"
                    ]
                    nextJob = job
                } else if let error = self.availabilityError() {
                    job.phase = .finished
                    self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                    job.specs.forEach(self.releaseOwnedWorkspaceLocked)
                    rejectStatus = 503
                    rejectBody = error
                    nextJob = job
                } else {
                    job.phase = .running
                    self.running[job.id] = job
                    _ = self.claimLocked(job.specs[0])
                    job.state.streaming = job.batchTimeout != nil
                    nextJob = job
                }
            }

            if shouldExit { return }
            if waitSeconds > 0 {
                self.waitForOutboundSignal(after: beforeGen, seconds: waitSeconds)
                continue
            }
            if let rejectBody, let job = nextJob {
                self.sendJSON(rejectStatus, rejectBody, on: job.conn, connID: job.connID, keepAlive: rejectStatus == 503 ? false : nil)
                continue
            }
            if let job = nextJob {
                self.executeRunningJob(job)
            }
        }
    }

    private func sendPart(_ data: Data, on state: ConnState) -> Bool {
        let sent = DispatchSemaphore(value: 0)
        queue.async {
            guard !state.cancelFlag.cancelled, !state.eof else {
                self.closeConnectionLocked(state)
                sent.signal()
                return
            }
            self.sendPreparedLocked(data, on: state.conn, connID: state.connID, state: state, keepAlive: true, partSent: sent)
        }
        sent.wait()
        return queue.sync { !state.cancelFlag.cancelled && !state.eof }
    }

    private func chunk(_ body: Data) -> Data {
        var data = Data((String(body.count + 1, radix: 16) + "\r\n").utf8)
        data.append(body)
        data.append(contentsOf: "\n\r\n".utf8)
        return data
    }

    private func executeRunningJob(_ job: QueuedJob) {
        let state = job.state
        var terminal: Data?
        var firstClaimHeld = true
        defer {
            if henge_tl_ci_wedged() == 0 {
                for spec in job.specs where spec.canCleanupCwd {
                    try? FileManager.default.removeItem(atPath: spec.cwdPath)
                }
            }
            self.queue.sync {
                job.phase = .finished
                self.running.removeValue(forKey: job.id)
                self.refreshCandidate()
                if firstClaimHeld { self.releaseClaimLocked(job.specs[0]) }
                self.queuedPayloadBytes = max(0, self.queuedPayloadBytes - job.payloadBytes)
                for spec in job.specs {
                    if let dir = spec.ownedJobDir { self.activeJobWorkspaces.remove(dir) }
                }
                if let terminal, !state.cancelFlag.cancelled {
                    self.sendPreparedLocked(terminal, on: job.conn, connID: job.connID, state: state,
                                            keepAlive: state.currentKeepAlive && henge_tl_ci_wedged() == 0)
                }
            }
        }
        let start = DispatchTime.now().uptimeNanoseconds
        func elapsed() -> Double { Double(DispatchTime.now().uptimeNanoseconds - start) / 1e9 }
        guard let budget = job.batchTimeout else {
            let spec = job.specs[0]
            let result = executeRunSpec(spec, index: nil) {
                self.queue.sync {
                    state.cancelFlag.cancelled ? 0 : Int32(max(0, Double(spec.reqTimeout) - elapsed()).rounded(.up))
                }
            }
            queue.sync {
                job.passed = result.passed && !result.wedged
                if result.status != 0 { job.completed = 1 }
                updateBackground(job)
            }
            guard result.status != 0 else {
                sendJSON(504, [
                    "ok": false,
                    "pre_dispatch": true,
                    "queue_timed_out": true,
                    "wedged": false,
                    "error": "Command timed out after \(spec.reqTimeout)s waiting to start"
                ], on: job.conn, connID: job.connID)
                return
            }
            sendRawJSON(result.status, body: result.body, on: job.conn, connID: job.connID, keepAlive: result.wedged ? false : nil)
            return
        }
        let header = queue.sync {
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n" +
            "X-CI-Cache-Epoch: \(cacheEpoch)\r\nConnection: \(state.currentKeepAlive ? "keep-alive" : "close")\r\n\r\n"
        }
        guard sendPart(Data(header.utf8), on: state) else { return }
        // Shared by the lanes; touched only on `queue`.
        var waiting = Array(job.specs.indices)
        var completed = 0, failed = 0
        var timedOut = false, stopped = false, disconnected = false
        let sendLock = NSLock()

        func secondsLeft() -> Int32 {
            guard !stopped else { return 0 }
            let remaining = budget - elapsed()
            disconnected = state.cancelFlag.cancelled || state.eof
            timedOut = remaining <= 0
            stopped = disconnected || timedOut
            return stopped ? 0 : Int32(remaining.rounded(.up))
        }

        func nextCommand() -> Int? {
            guard !waiting.isEmpty, secondsLeft() > 0 else { return nil }
            stopped = !firstClaimHeld && availabilityError() != nil
            guard !stopped else { return nil }
            let candidates = waiting.prefix(job.parallel == 1 ? 1 : waiting.count)
            guard let position = candidates.firstIndex(where: { (firstClaimHeld && $0 == 0) || claimLocked(job.specs[$0]) }) else { return nil }
            let index = waiting.remove(at: position)
            if index == 0 { firstClaimHeld = false }
            return index
        }

        func runLane() {
            while true {
                let generation = outboundGeneration()
                let (next, finished) = queue.sync { (nextCommand(), stopped || waiting.isEmpty) }
                guard let index = next else {
                    if finished { return }
                    waitForOutboundSignal(after: generation, seconds: 0.5)
                    continue
                }
                let spec = job.specs[index]
                let result = autoreleasepool {
                    executeRunSpec(spec, index: index) { self.queue.sync { min(spec.reqTimeout, secondsLeft()) } }
                }
                guard result.status != 0 else {
                    queue.sync { releaseClaimLocked(spec) }
                    continue
                }
                queue.sync {
                    completed += 1
                    job.completed = completed
                    updateBackground(job)
                    if !result.passed { failed += 1 }
                    timedOut = timedOut || elapsed() >= budget
                    stopped = stopped || timedOut || result.wedged || result.status == 503 || (job.failFast && !result.passed)
                }
                sendLock.lock()
                let delivered = sendPart(chunk(result.body), on: state)
                sendLock.unlock()
                queue.sync {
                    if !delivered { disconnected = true; stopped = true }
                    releaseClaimLocked(spec)
                }
            }
        }

        let lanes = DispatchGroup()
        for _ in 1..<max(1, min(job.parallel, job.specs.count)) { execQueue.async(group: lanes) { runLane() } }
        runLane()
        lanes.wait()
        guard !disconnected else { return }
        let used = Int(henge_tl_ci_jit_used())
        let skipped = job.specs.count - completed
        let passed = !timedOut && failed == 0 && skipped == 0
        let summary: [String: Any] = [
            "summary": true, "ok": passed,
            "total": job.specs.count, "completed": completed, "failed": failed, "skipped": skipped,
            "timed_out": timedOut, "duration_ms": elapsed() * 1000,
            "jit_used_bytes": used, "jit_remaining_bytes": max(0, Int(henge_tl_ci_jit_total()) - used)
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: summary) else {
            queue.sync { self.closeConnectionLocked(state) }
            return
        }
        queue.sync { job.passed = passed && henge_tl_ci_wedged() == 0 }
        terminal = chunk(data) + Data("0\r\n\r\n".utf8)
    }

    private typealias RunResult = (status: Int, body: Data, passed: Bool, wedged: Bool)

    /// `startTimeout` gives the seconds the command may run, or 0 to not start it: the result's status is then 0.
    private func executeRunSpec(_ job: RunSpec, index: Int?, startTimeout: @escaping () -> Int32) -> RunResult {
        func failure(_ status: Int, _ fields: [String: Any]) -> RunResult {
            var obj = fields
            if let index {
                obj["index"] = index
                obj["exit_code"] = 0
                obj["duration_ms"] = 0
                obj["stdout"] = ""
                obj["stderr"] = ""
                obj["stdout_truncated"] = false
                obj["stderr_truncated"] = false
            }
            return (status, (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8), false, henge_tl_ci_wedged() != 0)
        }
        do {
            try FileManager.default.createDirectory(atPath: job.cwdPath, withIntermediateDirectories: true)
        } catch {
            return failure(500, ["ok": false, "pre_dispatch": true, "error": "Failed to create cwd: \(error.localizedDescription)"])
        }

        let runID = UUID().uuidString
        var tempInURL: URL? = nil
        var finalInPath = job.resolvedStdinPath
        if finalInPath.isEmpty, let runStdinData = job.stdinData {
            let inURL = FileManager.default.temporaryDirectory.appendingPathComponent("ci-in-\(runID).bin")
            do {
                try runStdinData.write(to: inURL)
            } catch {
                return failure(500, ["ok": false, "pre_dispatch": true, "error": "Failed to write stdin temp file: \(error.localizedDescription)"])
            }
            tempInURL = inURL
            finalInPath = inURL.path
        }
        var timedOut = false
        defer {
            if !timedOut, let tempInURL { try? FileManager.default.removeItem(at: tempInURL) }
        }

        let argvStrings = [job.binPath] + job.extraArgs
        let envStrings = job.envMap.map { "\($0.key)=\($0.value)" }
        let cArgv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
        let cEnvp: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
        var retainGuestStrings = false
        defer {
            if !timedOut && !retainGuestStrings {
                for p in cArgv { free(p) }
                for p in cEnvp { free(p) }
            }
        }
        if cArgv.contains(where: { $0 == nil }) || cEnvp.contains(where: { $0 == nil }) {
            return failure(500, ["ok": false, "pre_dispatch": true, "error": "Out of memory duplicating guest argv/envp"])
        }

        guard let captureBufs = self.acquireCaptureBuffers() else {
            return failure(500, ["ok": false, "pre_dispatch": true, "error": "Out of memory allocating capture buffers"])
        }
        defer { self.releaseCaptureBuffers(captureBufs, timedOut: timedOut) }
        var capture = HengeCiCapture()
        var errBuf = [CChar](repeating: 0, count: 512)
        let t0 = CFAbsoluteTimeGetCurrent()
        capture.stdout_buf = captureBufs.stdout.assumingMemoryBound(to: UInt8.self)
        capture.stdout_cap = captureBufs.capacity
        capture.stderr_buf = captureBufs.stderr.assumingMemoryBound(to: UInt8.self)
        capture.stderr_cap = captureBufs.capacity
        var startTimeout = startTimeout
        if job.ciOnce { retainGuestStrings = true }
        let rc: Int32 = cArgv.withUnsafeBufferPointer { ab in
            cEnvp.withUnsafeBufferPointer { eb in
                let avPtr = UnsafePointer<UnsafePointer<CChar>?>(OpaquePointer(ab.baseAddress))
                let evPtr = UnsafePointer<UnsafePointer<CChar>?>(OpaquePointer(eb.baseAddress))
                return withUnsafeMutablePointer(to: &startTimeout) { ctx in
                    henge_tl_run_ci_mode(
                        job.binPath,
                        Int32(argvStrings.count), avPtr,
                        Int32(envStrings.count), evPtr,
                        job.cwdPath,
                        finalInPath.isEmpty ? nil : finalInPath,
                        { $0!.assumingMemoryBound(to: (() -> Int32).self).pointee() }, ctx,
                        job.ciOnce ? 1 : 0,
                        &capture,
                        &errBuf, errBuf.count
                    )
                }
            }
        }
        if rc == -4 { return (0, Data(), false, false) }
        if rc == -2 { timedOut = true }
        let elapsedMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0
        let outLen = min(Int(capture.stdout_captured), captureBufs.capacity)
        let errLen = min(Int(capture.stderr_captured), captureBufs.capacity)
        let stdoutText = outLen > 0 ? String(decoding: UnsafeRawBufferPointer(start: captureBufs.stdout, count: outLen), as: UTF8.self) : ""
        let stderrText = errLen > 0 ? String(decoding: UnsafeRawBufferPointer(start: captureBufs.stderr, count: errLen), as: UTF8.self) : ""
        let errText = String(cString: errBuf)
        let missingCalled = withUnsafePointer(to: &capture.missing_called) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
        let jitUsed = Int(henge_tl_ci_jit_used())
        let jitTotal = Int(henge_tl_ci_jit_total())
        let jitRemaining = max(0, jitTotal - jitUsed)
        let wedged = henge_tl_ci_wedged() != 0
        let arenaExhausted = (rc == -3)
        if arenaExhausted {
            return failure(503, [
                "ok": false,
                "pre_dispatch": true,
                "arena_exhausted": true,
                "wedged": wedged,
                "error": errText,
                "jobs_run": Int(henge_tl_ci_jobs_run()),
                "jit_used_bytes": jitUsed,
                "jit_total_bytes": jitTotal,
                "jit_remaining_bytes": jitRemaining,
                "arena_low": jitTotal > 0 && jitRemaining < Self.arenaLowThresholdBytes
            ])
        }
        let status = (rc == -2) ? 504 : 200
        var outText = stdoutText
        var errOutText = stderrText
        var outTrunc = capture.stdout_total > capture.stdout_captured
        var errTrunc = capture.stderr_total > capture.stderr_captured

        func makeResultPayload(_ o: String, _ e: String, _ ot: Bool, _ et: Bool) -> [String: Any] {
            var obj: [String: Any] = [
                "ok": rc >= 0 && errText.isEmpty && missingCalled.isEmpty,
                "exit_code": Int(rc),
                "duration_ms": (elapsedMs * 100.0).rounded() / 100.0,
                "stdout": o,
                "stderr": e,
                "stdout_bytes": Int(capture.stdout_total),
                "stderr_bytes": Int(capture.stderr_total),
                "stdout_truncated": ot,
                "stderr_truncated": et,
                "truncated": ot || et,
                "snapshot_reset": capture.snapshot_reset != 0,
                "missing_symbols_bound": Int(capture.missing_bound),
                "missing_symbol_called": missingCalled,
                "wedged": wedged,
                "arena_exhausted": false,
                "error": errText,
                "jobs_run": Int(henge_tl_ci_jobs_run()),
                "jit_used_bytes": jitUsed,
                "jit_total_bytes": jitTotal,
                "jit_remaining_bytes": jitRemaining,
                "arena_low": jitTotal > 0 && jitRemaining < Self.arenaLowThresholdBytes
            ]
            if let index { obj["index"] = index; obj["pre_dispatch"] = false }
            return obj
        }

        // Cap worst-case serialized JSON response strictly within maxSerializedResponseBytes (e.g. 6x escaping of NULs)
        // and pass the serialized Data directly to sendRawJSON without re-encoding.
        var resultObj = makeResultPayload(outText, errOutText, outTrunc, errTrunc)
        var bodyData = (try? JSONSerialization.data(withJSONObject: resultObj, options: [])) ?? Data("{}".utf8)
        while bodyData.count > Self.maxSerializedResponseBytes && (!outText.isEmpty || !errOutText.isEmpty) {
            if outText.count >= errOutText.count && !outText.isEmpty {
                outText = String(outText.prefix(outText.count / 2))
                outTrunc = true
            } else if !errOutText.isEmpty {
                errOutText = String(errOutText.prefix(errOutText.count / 2))
                errTrunc = true
            }
            resultObj = makeResultPayload(outText, errOutText, outTrunc, errTrunc)
            bodyData = (try? JSONSerialization.data(withJSONObject: resultObj, options: [])) ?? Data("{}".utf8)
        }
        return (status, bodyData, rc == 0 && resultObj["ok"] as? Bool == true, wedged)
    }
}
