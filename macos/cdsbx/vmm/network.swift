// The guest's network: the VM has no virtual NIC, so this VMM is its only way out, and it enforces the sandbox's
// egress policy for every flow, as OpenVMM's NIC does on Windows.
//
//   port 1030  TCP: the guest sends the original destination (IPv4 and port, 6 bytes); the VMM answers 1 and
//              relays the bytes if the policy allows the flow and the connection opens, otherwise 0
//   port 1031  raw IPv4 packets, each preceded by its length (u16, big-endian), both ways: UDP (DNS to the gateway is
//              answered by the Mac's resolver, as OpenVMM's gateway answers it) and ICMP echo
//
// Only init may hold the packet channel: it connects from a reserved vsock port (below 1024), which Linux
// grants only to processes with CAP_NET_BIND_SERVICE. That keeps unprivileged workloads out; a root workload
// controls the guest anyway, and the policy below still applies to every flow. TCP streams need no privilege.
// Flows are bounded (streams, UDP sessions, pings in flight) and run on their own threads, never on GCD's pool.
//
// A flow matching a `deny` rule is blocked, otherwise one matching an `allow` rule passes, otherwise `egress`
// decides. Rules see the guest's own destination, as on Windows. The gateway (10.0.0.1) answers DNS on port 53
// and stands for the Mac's loopback on other ports when `hostLoopback` lets the guest out; the broker port of a
// proxy-only adapter is always reachable.
import Foundation
import Virtualization

let streamPort: UInt32 = 1030
let packetPort: UInt32 = 1031
let protoICMP: UInt8 = 1
let protoTCP: UInt8 = 6
let protoUDP: UInt8 = 17

struct NetworkSpec: Codable {
    var egress: String
    var allow: [String]
    var deny: [String]
    var hostLoopback: String
    var proxyPort: UInt16?
    var gateway: String
}

let maxStreams = 1024
let maxUDPSessions = 256
let maxPings = 64

func ipv4(_ text: String) -> UInt32? {
    let fields = text.split(separator: ".", omittingEmptySubsequences: false)
    guard fields.count == 4 else { return nil }
    var ip: UInt32 = 0
    for field in fields {
        guard (1...3).contains(field.count), field.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = UInt32(field), value < 256 else { return nil }
        ip = ip << 8 | value
    }
    return ip
}

func number(_ text: Substring) -> UInt32? {
    guard (1...5).contains(text.count), text.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
    return UInt32(text)
}

/// Runs `body` on its own thread with a small stack.
func spawn(_ body: @escaping () -> Void) {
    let thread = Thread(block: body)
    thread.stackSize = 256 * 1024
    thread.start()
}

struct RuleError: Error, CustomStringConvertible {
    let rule: String
    var description: String { "malformed native rule \(rule)" }
}

func dotted(_ ip: UInt32) -> String {
    "\(ip >> 24).\(ip >> 16 & 255).\(ip >> 8 & 255).\(ip & 255)"
}

/// One native rule: `CIDR`, `CIDR:PROTOCOL`, `CIDR:PROTOCOL:PORT` or `CIDR:PROTOCOL:FIRST-LAST`.
struct Rule {
    var network: UInt32
    var mask: UInt32
    var proto: UInt8?
    var ports: ClosedRange<UInt16>?

    /// Parses a rule as NVX lowers it. IPv6 rules give nil: the guest network is IPv4 only. Anything else that
    /// does not parse is an error, so that no rule is ever silently ignored.
    static func parse(_ text: String) throws -> Rule? {
        let slash = text.firstIndex(of: "/")
        let address = String(text[..<(slash ?? text.endIndex)])
        if address.contains(":") { return nil }
        guard let slash, let ip = ipv4(address) else { throw RuleError(rule: text) }
        let rest = text[text.index(after: slash)...].split(separator: ":", omittingEmptySubsequences: false)
        guard rest.count <= 3, let prefix = number(rest[0]), prefix <= 32 else { throw RuleError(rule: text) }
        let mask: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
        var rule = Rule(network: ip & mask, mask: mask, proto: nil, ports: nil)
        if rest.count > 1 {
            switch rest[1] {
            case "tcp": rule.proto = protoTCP
            case "udp": rule.proto = protoUDP
            case "icmp": rule.proto = protoICMP
            default: throw RuleError(rule: text)
            }
        }
        if rest.count > 2 {
            let bounds = rest[2].split(separator: "-", omittingEmptySubsequences: false).map(number)
            guard rule.proto != protoICMP, (1...2).contains(bounds.count), let first = bounds.first!,
                  let last = bounds.last!, first >= 1, first <= last, last <= 65535 else { throw RuleError(rule: text) }
            rule.ports = UInt16(first)...UInt16(last)
        }
        return rule
    }

    func matches(_ ip: UInt32, _ proto: UInt8, _ port: UInt16?) -> Bool {
        guard ip & mask == network else { return false }
        if let rule = self.proto, rule != proto { return false }
        if let range = ports {
            guard let port, range.contains(port) else { return false }
        }
        return true
    }
}

final class Network: NSObject, VZVirtioSocketListenerDelegate {
    let spec: NetworkSpec
    let allow: [Rule]
    let deny: [Rule]
    let gateway: UInt32
    let resolver: String
    /// The packet channel from init; guarded by `writeLock`.
    var packets: VZVirtioSocketConnection?
    let writeLock = NSLock()
    var udp: [String: Int32] = [:]
    let udpLock = NSLock()
    var ipId: UInt16 = 1
    var streams = 0
    var pings = 0
    let countLock = NSLock()

    init(spec: NetworkSpec) throws {
        self.spec = spec
        allow = try spec.allow.compactMap(Rule.parse)
        deny = try spec.deny.compactMap(Rule.parse)
        guard let gateway = ipv4(spec.gateway) else { throw RuleError(rule: spec.gateway) }
        self.gateway = gateway
        resolver = Network.systemResolver()
    }

    /// Destinations no guest flow may reach on the Mac: "this network", loopback, multicast and reserved
    /// addresses, broadcast, and the guest's own subnet other than its gateway.
    func special(_ ip: UInt32) -> Bool {
        let first = ip >> 24
        return first == 0 || first == 127 || first >= 224 || (ip ^ gateway) & 0xffff_ff00 == 0
    }

    /// Takes one unit of `counter` if fewer than `limit` are in use.
    func take(_ counter: ReferenceWritableKeyPath<Network, Int>, _ limit: Int) -> Bool {
        countLock.lock()
        defer { countLock.unlock() }
        guard self[keyPath: counter] < limit else { return false }
        self[keyPath: counter] += 1
        return true
    }

    func release(_ counter: ReferenceWritableKeyPath<Network, Int>) {
        countLock.lock()
        self[keyPath: counter] -= 1
        countLock.unlock()
    }

    /// The Mac's first IPv4 name server, as the system's resolver configuration lists it.
    static func systemResolver() -> String {
        let text = (try? String(contentsOfFile: "/etc/resolv.conf", encoding: .utf8)) ?? ""
        for line in text.split(separator: "\n") {
            let words = line.split(separator: " ")
            if words.count >= 2, words[0] == "nameserver", ipv4(String(words[1])) != nil { return String(words[1]) }
        }
        return "1.1.1.1"
    }

    func allows(_ ip: UInt32, _ proto: UInt8, _ port: UInt16?) -> Bool {
        if deny.contains(where: { $0.matches(ip, proto, port) }) { return false }
        if allow.contains(where: { $0.matches(ip, proto, port) }) { return true }
        return spec.egress == "allow"
    }

    /// Where a guest flow goes on the Mac, if anywhere.
    func target(_ ip: UInt32, _ proto: UInt8, _ port: UInt16) -> (String, UInt16)? {
        if ip == gateway {
            if proto == protoTCP, let proxy = spec.proxyPort, port == proxy { return ("127.0.0.1", port) }
            guard allows(ip, proto, port) else { return nil }
            if port == 53 { return (resolver, 53) }
            return spec.hostLoopback != "deny" ? ("127.0.0.1", port) : nil
        }
        guard !special(ip), allows(ip, proto, port) else { return nil }
        return (dotted(ip), port)
    }

    func attach(_ device: VZVirtioSocketDevice) {
        device.setSocketListener(listenerFor(), forPort: streamPort)
        device.setSocketListener(listenerFor(), forPort: packetPort)
    }

    private func listenerFor() -> VZVirtioSocketListener {
        let listener = VZVirtioSocketListener()
        listener.delegate = self
        return listener
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection, from socketDevice: VZVirtioSocketDevice) -> Bool {
        if connection.destinationPort == streamPort {
            guard take(\.streams, maxStreams) else { return false }
            spawn {
                self.stream(connection)
                self.release(\.streams)
            }
            return true
        }
        guard connection.sourcePort < 1024 else { return false }
        writeLock.lock()
        packets = connection
        writeLock.unlock()
        spawn { self.readPackets(connection) }
        return true
    }

    // MARK: TCP

    func stream(_ connection: VZVirtioSocketConnection) {
        let guest = connection.fileDescriptor
        var header = [UInt8](repeating: 0, count: 6)
        var wait = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(guest, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        guard readExactly(guest, &header, 6) else { connection.close(); return }
        wait = timeval(tv_sec: 0, tv_usec: 0)
        setsockopt(guest, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        let ip = UInt32(header[0]) << 24 | UInt32(header[1]) << 16 | UInt32(header[2]) << 8 | UInt32(header[3])
        let port = UInt16(header[4]) << 8 | UInt16(header[5])
        guard let (host, hostPort) = target(ip, protoTCP, port), let socket = connectTCP(host, hostPort) else {
            writeAll(guest, Data([0]))
            connection.close()
            return
        }
        writeAll(guest, Data([1]))
        // One thread per direction: a peer that stops reading must not stall the other direction.
        let done = DispatchSemaphore(value: 0)
        spawn {
            pump(socket, guest)
            done.signal()
        }
        pump(guest, socket)
        done.wait()
        close(socket)
        connection.close()
    }

    func connectTCP(_ host: String, _ port: UInt16) -> Int32? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, host, &addr.sin_addr)
        // Nonblocking connect with a deadline, then back to blocking for the relay.
        let flags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { close(fd); return nil }
            var poll = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            var error: Int32 = 0
            var size = socklen_t(MemoryLayout<Int32>.size)
            guard Darwin.poll(&poll, 1, 10_000) == 1, getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else {
                close(fd)
                return nil
            }
        }
        _ = fcntl(fd, F_SETFL, flags)
        return fd
    }

    // MARK: packets

    func readPackets(_ connection: VZVirtioSocketConnection) {
        let fd = connection.fileDescriptor
        var length = [UInt8](repeating: 0, count: 2)
        var packet = [UInt8](repeating: 0, count: 65536)
        while readExactly(fd, &length, 2) {
            let n = Int(length[0]) << 8 | Int(length[1])
            guard readExactly(fd, &packet, n) else { return }
            handle(Array(packet[0..<n]))
        }
    }

    func readExactly(_ fd: Int32, _ buffer: inout [UInt8], _ count: Int) -> Bool {
        var offset = 0
        while offset < count {
            let n = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress! + offset, count - offset) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return false }
            offset += n
        }
        return true
    }

    func handle(_ p: [UInt8]) {
        guard p.count >= 20, p[0] >> 4 == 4 else { return }
        let ihl = Int(p[0] & 15) * 4
        // Only whole datagrams: a fragment has no ports to check.
        guard ihl >= 20, p.count >= ihl + 8, (UInt16(p[6]) << 8 | UInt16(p[7])) & 0x3fff == 0 else { return }
        let proto = p[9]
        let src = word(p, 12), dst = word(p, 16)
        let body = Array(p[ihl...])
        switch proto {
        case protoUDP:
            let sport = UInt16(body[0]) << 8 | UInt16(body[1])
            let dport = UInt16(body[2]) << 8 | UInt16(body[3])
            let payload = Array(body[8...])
            guard let (host, port) = target(dst, protoUDP, dport) else { return }
            sendUDP(payload, host: host, port: port, guest: src, guestPort: sport, origin: dst, originPort: dport)
        case protoICMP where body[0] == 8:
            guard dst == gateway || !special(dst), allows(dst, protoICMP, nil), take(\.pings, maxPings) else { return }
            spawn {
                self.echo(body, guest: src, origin: dst)
                self.release(\.pings)
            }
        default:
            return
        }
    }

    func word(_ p: [UInt8], _ at: Int) -> UInt32 {
        UInt32(p[at]) << 24 | UInt32(p[at + 1]) << 16 | UInt32(p[at + 2]) << 8 | UInt32(p[at + 3])
    }

    /// One UDP socket per guest flow, kept while replies may still come.
    func sendUDP(_ payload: [UInt8], host: String, port: UInt16, guest: UInt32, guestPort: UInt16, origin: UInt32, originPort: UInt16) {
        let key = "\(guestPort)-\(origin)-\(originPort)"
        // Send under the lock: once a session ends, its descriptor may belong to another socket.
        udpLock.lock()
        defer { udpLock.unlock() }
        var fd = udp[key] ?? -1
        if fd < 0 {
            guard udp.count < maxUDPSessions else { return }
            fd = socket(AF_INET, SOCK_DGRAM, 0)
            guard fd >= 0 else { return }
            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            inet_pton(AF_INET, host, &addr.sin_addr)
            _ = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            var idle = timeval(tv_sec: port == 53 ? 10 : 60, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &idle, socklen_t(MemoryLayout<timeval>.size))
            udp[key] = fd
            let socketFd = fd
            spawn {
                var buffer = [UInt8](repeating: 0, count: 65535)
                while true {
                    let n = recv(socketFd, &buffer, buffer.count, 0)
                    if n <= 0 { break }
                    self.deliver(udp: Array(buffer[0..<n]), from: origin, fromPort: originPort, to: guest, toPort: guestPort)
                }
                self.udpLock.lock()
                self.udp[key] = nil
                self.udpLock.unlock()
                close(socketFd)
            }
        }
        _ = payload.withUnsafeBytes { send(fd, $0.baseAddress, payload.count, 0) }
    }

    /// An ICMP echo through the Mac's unprivileged ICMP sockets; the reply keeps the guest's identifier.
    func echo(_ request: [UInt8], guest: UInt32, origin: UInt32) {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = (origin == gateway ? 0x7f00_0001 : origin).bigEndian
        var message = request
        message[2] = 0; message[3] = 0
        let sum = checksum(message)
        message[2] = UInt8(sum >> 8); message[3] = UInt8(sum & 255)
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, message, message.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard sent == message.count else { return }
        var buffer = [UInt8](repeating: 0, count: 65535)
        let n = recv(fd, &buffer, buffer.count, 0)
        guard n > 0 else { return }
        var reply = Array(buffer[0..<n])
        if reply.count >= 20, reply[0] >> 4 == 4 {
            let headerLength = Int(reply[0] & 15) * 4
            reply = Array(reply[headerLength..<reply.count])
        }
        guard reply.count >= 8, reply[0] == 0 else { return }
        // The Mac may have rewritten the identifier: give the guest back its own.
        reply[4] = request[4]; reply[5] = request[5]
        reply[2] = 0; reply[3] = 0
        let replySum = checksum(reply)
        reply[2] = UInt8(replySum >> 8); reply[3] = UInt8(replySum & 255)
        deliver(packet: ipPacket(proto: protoICMP, from: origin, to: guest, body: reply))
    }

    func deliver(udp payload: [UInt8], from: UInt32, fromPort: UInt16, to: UInt32, toPort: UInt16) {
        var body = [UInt8](repeating: 0, count: 8)
        body[0] = UInt8(fromPort >> 8); body[1] = UInt8(fromPort & 255)
        body[2] = UInt8(toPort >> 8); body[3] = UInt8(toPort & 255)
        let length = UInt16(8 + payload.count)
        body[4] = UInt8(length >> 8); body[5] = UInt8(length & 255)
        // A zero checksum means none, which IPv4 allows for UDP.
        body.append(contentsOf: payload)
        deliver(packet: ipPacket(proto: protoUDP, from: from, to: to, body: body))
    }

    func ipPacket(proto: UInt8, from: UInt32, to: UInt32, body: [UInt8]) -> [UInt8] {
        writeLock.lock()
        ipId &+= 1
        let id = ipId
        writeLock.unlock()
        let total = UInt16(20 + body.count)
        var header: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 255), UInt8(id >> 8), UInt8(id & 255), 0x40, 0, 64, proto, 0, 0]
        for ip in [from, to] { header += [UInt8(ip >> 24), UInt8(ip >> 16 & 255), UInt8(ip >> 8 & 255), UInt8(ip & 255)] }
        let sum = checksum(header)
        header[10] = UInt8(sum >> 8); header[11] = UInt8(sum & 255)
        return header + body
    }

    func deliver(packet: [UInt8]) {
        guard packet.count <= 65535 else { return }
        var frame = Data([UInt8(packet.count >> 8), UInt8(packet.count & 255)])
        frame.append(contentsOf: packet)
        writeLock.lock()
        defer { writeLock.unlock() }
        guard let connection = packets else { return }
        writeAll(connection.fileDescriptor, frame)
    }
}

/// The Internet checksum.
func checksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var i = 0
    while i + 1 < bytes.count {
        sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
        i += 2
    }
    if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(sum)
}
