// cdsbx-vmm: the VMM process of cdsbx on macOS, on Apple's Virtualization framework. It plays the part that
// openvmm.exe plays on Windows: one process per VM, which cdsbx starts with the VM's private run directory.
//
//   cdsbx-vmm <vm-dir>
//
// It reads <vm-dir>/vm.json (written by cdsbx), boots or restores the VM, and serves in <vm-dir>:
//
//   guest.sock    each connection is spliced to the guest agent's vsock port (the host link of cdsbx-init)
//   control.sock  one JSON request per line: stop, kill, pause, resume, detach, share, status
//   console.log   the guest console (hvc0)
//   outcome.json  written when the VM ends: the guest's exit status and whether it shut down cleanly
//
// The guest has no real-time clock: the VMM passes the time on the kernel command line, and sends an activation (time
// and entropy, plus the transaction of a restore) to the guest's activation port once it runs, after a restore, and
// when the Mac wakes. A capture VM saves itself when the guest reports that it is quiescent, then ends.
import AppKit
import Foundation
import Virtualization

let linkPort: UInt32 = 1024
let activationPort: UInt32 = 1025
let capturePort: UInt32 = 1026
let exitPort: UInt32 = 1027
let stateFile = "state.vzvmsave"
let machineIdFile = "machine.id"

struct DiskSpec: Codable {
    var path: String
    var readOnly: Bool
    var id: String
}

struct ShareSpec: Codable {
    var path: String
    var readOnly: Bool
}

struct Spec: Codable {
    var kernel: String
    var initramfs: String
    var cmdline: String
    var cpus: Int
    var memoryMiB: UInt64
    var disks: [DiskSpec]
    var shares: [String: ShareSpec]
    /// A template directory (state.vzvmsave and machine.id) to restore instead of booting.
    var restore: String?
    /// The restore's transaction, 32 hex digits, which the guest reports to the host.
    var transaction: String?
    /// A directory to save the VM to once the guest is quiescent, ending the VM.
    var capture: String?
    /// The process whose exit stops the VM, until a `detach` request.
    var owner: Int32?
    /// The egress policy, when the guest has a network.
    var network: NetworkSpec?
}

struct Outcome: Codable {
    var statusCode: Int?
    var teardownComplete: Bool
    var category: String?
    var error: String?
}

func log(_ message: String) {
    FileHandle.standardError.write(Data("cdsbx-vmm: \(message)\n".utf8))
}

func fail(_ message: String) -> Never {
    log(message)
    exit(1)
}

// MARK: - Unix sockets

func listenUnix(_ path: String) -> Int32 {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8CString)
    guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { fail("socket path too long: \(path)") }
    withUnsafeMutableBytes(of: &addr.sun_path) { dst in bytes.withUnsafeBytes { dst.copyMemory(from: $0) } }
    let bound = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 16) == 0 else { fail("cannot listen on \(path): \(errno)") }
    return fd
}

func acceptLoop(_ fd: Int32, _ handle: @escaping (Int32) -> Void) {
    Thread.detachNewThread {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 {
                if errno == EINTR { continue }
                return
            }
            var on: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            handle(client)
        }
    }
}

/// Copies `from` to `to` until end of file, then shuts down the write side of `to`.
func pump(_ from: Int32, _ to: Int32) {
    var buffer = [UInt8](repeating: 0, count: 64 * 1024)
    outer: while true {
        let n = read(from, &buffer, buffer.count)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { break }
        var offset = 0
        while offset < n {
            let w = buffer.withUnsafeBytes { write(to, $0.baseAddress! + offset, n - offset) }
            if w < 0 && errno == EINTR { continue }
            if w <= 0 { break outer }
            offset += w
        }
    }
    shutdown(to, SHUT_WR)
}

func writeAll(_ fd: Int32, _ data: Data) {
    data.withUnsafeBytes { raw in
        var offset = 0
        while offset < raw.count {
            let w = write(fd, raw.baseAddress! + offset, raw.count - offset)
            if w < 0 && errno == EINTR { continue }
            if w <= 0 { return }
            offset += w
        }
    }
}

func readLine(_ fd: Int32) -> String? {
    var line = Data()
    var byte: UInt8 = 0
    while true {
        let n = read(fd, &byte, 1)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { return line.isEmpty ? nil : String(decoding: line, as: UTF8.self) }
        if byte == 10 { return String(decoding: line, as: UTF8.self) }
        line.append(byte)
    }
}

// MARK: - The VM

final class Vmm: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate {
    let dir: URL
    let spec: Spec
    var vm: VZVirtualMachine!
    var share: VZMultipleDirectoryShare!
    var exitStatus: Int?
    var detached = false
    var finished = false
    var consoleLog: FileHandle!
    var ownerSource: DispatchSourceProcess?
    var machineId: VZGenericMachineIdentifier!
    lazy var exitListener = ExitListener(self)
    var network: Network?
    var wakeObserver: NSObjectProtocol?

    init(dir: URL, spec: Spec) {
        self.dir = dir
        self.spec = spec
    }

    func machineIdentifier() -> VZGenericMachineIdentifier {
        if let restore = spec.restore {
            let url = URL(fileURLWithPath: restore).appendingPathComponent(machineIdFile)
            guard let data = try? Data(contentsOf: url), let id = VZGenericMachineIdentifier(dataRepresentation: data) else {
                fail("the template has no machine identity: \(url.path)")
            }
            return id
        }
        return VZGenericMachineIdentifier()
    }

    func configuration(time: Date) throws -> VZVirtualMachineConfiguration {
        let config = VZVirtualMachineConfiguration()
        let platform = VZGenericPlatformConfiguration()
        machineId = machineIdentifier()
        platform.machineIdentifier = machineId
        config.platform = platform
        let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: spec.kernel))
        boot.initialRamdiskURL = URL(fileURLWithPath: spec.initramfs)
        let seconds = time.timeIntervalSince1970
        let whole = Int64(seconds.rounded(.down))
        let nanos = Int64((seconds - Double(whole)) * 1e9)
        boot.commandLine = "\(spec.cmdline) console=hvc0 cdsbx.time=\(whole).\(nanos)"
        config.bootLoader = boot
        config.cpuCount = spec.cpus
        config.memorySize = spec.memoryMiB << 20

        let console = Pipe()
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: console.fileHandleForWriting)
        config.serialPorts = [serial]
        watchConsole(console.fileHandleForReading)

        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        config.storageDevices = try spec.disks.map { disk in
            let attachment = try VZDiskImageStorageDeviceAttachment(
                url: URL(fileURLWithPath: disk.path), readOnly: disk.readOnly,
                cachingMode: disk.readOnly ? .cached : .automatic, synchronizationMode: .fsync)
            let device = VZVirtioBlockDeviceConfiguration(attachment: attachment)
            device.blockDeviceIdentifier = disk.id
            return device
        }
        // One file system device with every grant as a named directory, the shape of OpenVMM's export.
        let fs = VZVirtioFileSystemDeviceConfiguration(tag: "microvm")
        fs.share = VZMultipleDirectoryShare(directories: spec.shares.mapValues {
            VZSharedDirectory(url: URL(fileURLWithPath: $0.path), readOnly: $0.readOnly)
        })
        config.directorySharingDevices = [fs]
        try config.validate()
        if spec.restore != nil || spec.capture != nil {
            try config.validateSaveRestoreSupport()
        }
        return config
    }

    func watchConsole(_ reader: FileHandle) {
        let path = dir.appendingPathComponent("console.log").path
        FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600])
        consoleLog = FileHandle(forWritingAtPath: path)
        Thread.detachNewThread {
            var pending = ""
            while true {
                let data = reader.availableData
                if data.isEmpty { return }
                self.consoleLog.write(data)
                pending += String(decoding: data, as: UTF8.self)
                while let newline = pending.firstIndex(of: "\n") {
                    let line = pending[..<newline].trimmingCharacters(in: .whitespacesAndNewlines)
                    pending = String(pending[pending.index(after: newline)...])
                    if let code = line.split(separator: " ").last, line.hasPrefix("cdsbx-exit "), let status = Int(code) {
                        DispatchQueue.main.async { self.exitStatus = status }
                    }
                }
                if pending.count > 4096 { pending = String(pending.suffix(256)) }
            }
        }
    }

    func start() {
        let config: VZVirtualMachineConfiguration
        do { config = try configuration(time: Date()) } catch { fail("invalid VM: \(error.localizedDescription)") }
        share = (config.directorySharingDevices.first as? VZVirtioFileSystemDeviceConfiguration)?.share as? VZMultipleDirectoryShare
        vm = VZVirtualMachine(configuration: config, queue: .main)
        vm.delegate = self
        let sockets = vm.socketDevices.first as! VZVirtioSocketDevice
        if spec.capture != nil {
            let listener = VZVirtioSocketListener()
            listener.delegate = self
            sockets.setSocketListener(listener, forPort: capturePort)
        }
        if let spec = spec.network {
            do { network = try Network(spec: spec) } catch { fail("invalid network policy: \(error)") }
            network?.attach(sockets)
        }
        let exits = VZVirtioSocketListener()
        exits.delegate = exitListener
        sockets.setSocketListener(exits, forPort: exitPort)
        serveSockets()
        watchOwner()
        if let restore = spec.restore {
            let url = URL(fileURLWithPath: restore).appendingPathComponent(stateFile)
            vm.restoreMachineStateFrom(url: url) { error in
                if let error { self.finish(category: "restore", error: "restore failed: \(error.localizedDescription)"); return }
                self.vm.resume { result in
                    if case .failure(let error) = result { self.finish(category: "restore", error: "resume failed: \(error.localizedDescription)"); return }
                    self.activate(restored: true)
                }
            }
        } else {
            vm.start { result in
                if case .failure(let error) = result { self.finish(category: "start", error: "start failed: \(error.localizedDescription)"); return }
                self.activate(restored: false)
            }
        }
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            self.activate(restored: false)
        }
    }

    // MARK: activation

    func transaction() -> [UInt8] {
        guard let hex = spec.transaction, hex.count == 32 else { return [UInt8](repeating: 0, count: 16) }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16) ?? 0)
            index = next
        }
        return bytes
    }

    func activationMessage(restored: Bool) -> Data {
        var message = Data([1, restored ? 1 : 0])
        message.append(contentsOf: restored ? transaction() : [UInt8](repeating: 0, count: 16))
        let now = Date().timeIntervalSince1970
        let seconds = UInt64(now.rounded(.down))
        let nanos = UInt32((now - Double(seconds)) * 1e9)
        withUnsafeBytes(of: seconds.littleEndian) { message.append(contentsOf: $0) }
        withUnsafeBytes(of: nanos.littleEndian) { message.append(contentsOf: $0) }
        var entropy = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, entropy.count, &entropy) == errSecSuccess else { fail("no host entropy") }
        message.append(contentsOf: entropy)
        return message
    }

    /// Delivers the time and fresh entropy (and a restore's transaction) to the guest, retrying until it listens.
    func activate(restored: Bool, attempt: Int = 0) {
        guard !finished, vm.state == .running else { return }
        let device = vm.socketDevices.first as! VZVirtioSocketDevice
        device.connect(toPort: activationPort) { result in
            switch result {
            case .success(let connection):
                let message = self.activationMessage(restored: restored)
                DispatchQueue.global().async {
                    writeAll(connection.fileDescriptor, message)
                    var ack: UInt8 = 0
                    let n = read(connection.fileDescriptor, &ack, 1)
                    connection.close()
                    if n != 1 || ack != 1 { log("the guest refused its activation") }
                }
            case .failure:
                if attempt < 6000 {
                    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(5)) { self.activate(restored: restored, attempt: attempt + 1) }
                } else {
                    log("the guest never took its activation")
                }
            }
        }
    }

    // MARK: sockets

    func serveSockets() {
        let guest = listenUnix(dir.appendingPathComponent("guest.sock").path)
        acceptLoop(guest) { client in self.link(client, attempt: 0, deadline: Date().addingTimeInterval(45)) }
        let control = listenUnix(dir.appendingPathComponent("control.sock").path)
        acceptLoop(control) { client in
            DispatchQueue.global().async {
                while let line = readLine(client) {
                    let reply = DispatchQueue.main.sync { self.control(line) }
                    writeAll(client, Data((reply + "\n").utf8))
                }
                close(client)
            }
        }
    }

    /// Splices a host client to the guest agent, retrying while the guest starts.
    func link(_ client: Int32, attempt: Int, deadline: Date) {
        DispatchQueue.main.async {
            guard !self.finished, let vm = self.vm, vm.state == .running else {
                if Date() < deadline && !self.finished {
                    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(5)) { self.link(client, attempt: attempt + 1, deadline: deadline) }
                } else {
                    close(client)
                }
                return
            }
            (vm.socketDevices.first as! VZVirtioSocketDevice).connect(toPort: linkPort) { result in
                switch result {
                case .success(let connection):
                    let guest = connection.fileDescriptor
                    let group = DispatchGroup()
                    for (from, to) in [(client, guest), (guest, client)] {
                        group.enter()
                        DispatchQueue.global().async { pump(from, to); group.leave() }
                    }
                    group.notify(queue: .global()) {
                        connection.close()
                        close(client)
                    }
                case .failure:
                    if Date() < deadline {
                        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(2)) { self.link(client, attempt: attempt + 1, deadline: deadline) }
                    } else {
                        close(client)
                    }
                }
            }
        }
    }

    func control(_ line: String) -> String {
        guard let request = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any], let op = request["op"] as? String else {
            return #"{"error":"invalid request"}"#
        }
        switch op {
        case "status":
            return #"{"ok":true,"state":"\#(vm.state.rawValue)"}"#
        case "detach":
            detached = true
            ownerSource?.cancel()
            return #"{"ok":true}"#
        case "owner":
            guard let pid = request["pid"] as? Int else { return #"{"error":"owner needs a pid"}"# }
            ownerSource?.cancel()
            detached = false
            watchOwner(Int32(pid))
            return #"{"ok":true}"#
        case "kill":
            vm.stop { _ in self.finish(category: "killed", error: nil) }
            return #"{"ok":true}"#
        case "pause":
            vm.pause { _ in }
            return #"{"ok":true}"#
        case "resume":
            vm.resume { _ in self.activate(restored: false) }
            return #"{"ok":true}"#
        case "share":
            guard let name = request["name"] as? String, let path = request["path"] as? String else { return #"{"error":"share needs name and path"}"# }
            var directories = share?.directories ?? [:]
            directories[name] = VZSharedDirectory(url: URL(fileURLWithPath: path), readOnly: request["readOnly"] as? Bool ?? true)
            let updated = VZMultipleDirectoryShare(directories: directories)
            (vm.directorySharingDevices.first as? VZVirtioFileSystemDevice)?.share = updated
            share = updated
            return #"{"ok":true}"#
        default:
            return #"{"error":"unknown request"}"#
        }
    }

    func watchOwner(_ owner: Int32? = nil) {
        guard let owner = owner ?? spec.owner else { return }
        let source = DispatchSource.makeProcessSource(identifier: pid_t(owner), eventMask: .exit, queue: .main)
        source.setEventHandler {
            guard !self.detached else { return }
            log("owner \(owner) exited; stopping the VM")
            self.vm.stop { _ in self.finish(category: "owner-exited", error: nil) }
        }
        source.resume()
        ownerSource = source
        if kill(pid_t(owner), 0) != 0 && errno == ESRCH {
            fail("owner \(owner) is not running")
        }
    }

    // MARK: capture

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        // Only init may capture: it connects from a reserved port, which needs CAP_NET_BIND_SERVICE.
        guard let target = spec.capture, connection.sourcePort < 1024 else { return false }
        DispatchQueue.global().async {
            var byte: UInt8 = 0
            guard read(connection.fileDescriptor, &byte, 1) == 1 else { return }
            DispatchQueue.main.async { self.save(to: URL(fileURLWithPath: target), connection: connection) }
        }
        return true
    }

    func save(to target: URL, connection: VZVirtioSocketConnection) {
        vm.pause { result in
            if case .failure(let error) = result { self.finish(category: "capture", error: "pause failed: \(error.localizedDescription)"); return }
            do {
                try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                try self.machineId.dataRepresentation.write(to: target.appendingPathComponent(machineIdFile), options: .atomic)
            } catch {
                self.finish(category: "capture", error: "cannot write the template: \(error.localizedDescription)")
                return
            }
            self.vm.saveMachineStateTo(url: target.appendingPathComponent(stateFile)) { error in
                if let error { self.finish(category: "capture", error: "save failed: \(error.localizedDescription)"); return }
                self.vm.stop { _ in
                    self.exitStatus = 0
                    self.finish(category: "captured", error: nil, clean: true)
                }
            }
        }
    }

    // MARK: end

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        // The guest reports its status on the console just before it powers off; let that line arrive.
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(50)) {
            self.finish(category: nil, error: nil, clean: self.exitStatus != nil)
        }
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        finish(category: "vm", error: error.localizedDescription)
    }

    func finish(category: String?, error: String?, clean: Bool = false) {
        guard !finished else { return }
        finished = true
        if let error { log(error) }
        let outcome = Outcome(statusCode: exitStatus, teardownComplete: clean, category: category, error: error)
        let path = dir.appendingPathComponent("outcome.json")
        if let data = try? JSONEncoder().encode(outcome) {
            FileManager.default.createFile(atPath: path.path, contents: data, attributes: [.posixPermissions: 0o600])
        }
        for name in ["guest.sock", "control.sock"] { unlink(dir.appendingPathComponent(name).path) }
        exit(error == nil ? 0 : 1)
    }
}

/// Takes the guest's exit status, which it reports just before it powers off.
final class ExitListener: NSObject, VZVirtioSocketListenerDelegate {
    unowned let vmm: Vmm
    init(_ vmm: Vmm) { self.vmm = vmm }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        // Only init reports the exit status: it connects from a reserved port, which needs CAP_NET_BIND_SERVICE.
        guard connection.sourcePort < 1024 else { return false }
        DispatchQueue.global().async {
            let line = readLine(connection.fileDescriptor) ?? ""
            if let status = Int(line.trimmingCharacters(in: .whitespacesAndNewlines)) {
                DispatchQueue.main.sync { self.vmm.exitStatus = status }
            }
            writeAll(connection.fileDescriptor, Data([1]))
            connection.close()
        }
        return true
    }
}

// MARK: - main

signal(SIGPIPE, SIG_IGN)
guard CommandLine.arguments.count == 2 else { fail("usage: cdsbx-vmm <vm-dir>") }
let dir = URL(fileURLWithPath: CommandLine.arguments[1])
guard let data = FileManager.default.contents(atPath: dir.appendingPathComponent("vm.json").path) else { fail("missing vm.json") }
let spec: Spec
do { spec = try JSONDecoder().decode(Spec.self, from: data) } catch { fail("invalid vm.json: \(error)") }
let vmm = Vmm(dir: dir, spec: spec)
DispatchQueue.main.async { vmm.start() }
RunLoop.main.run()
