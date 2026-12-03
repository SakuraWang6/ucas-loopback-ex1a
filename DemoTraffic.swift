import Darwin
import Foundation

enum DemoTraffic {
    private struct Failure: LocalizedError {
        let errorDescription: String?

        init(_ message: String) { errorDescription = message }
    }

    static func run() throws {
        try exchangeHTTP()
        try exchangeUDP()
        try ping("/sbin/ping", arguments: ["-n", "-c", "1", "-t", "2", "127.0.0.1"])
        try ping("/sbin/ping6", arguments: ["-n", "-c", "1", "::1"])
    }

    private static func exchangeHTTP() throws {
        let listener = try openSocket(AF_INET, SOCK_STREAM)
        defer { close(listener) }
        try setOption(listener, SO_REUSEADDR, Int32(1))

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = LiveCapture.demoPort.bigEndian
        address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
        try bindSocket(listener, to: &address)
        guard listen(listener, 1) == 0 else { throw socketFailure("监听本机 HTTP") }

        let client = try openSocket(AF_INET, SOCK_STREAM)
        defer { close(client) }
        try connectSocket(client, to: &address)
        try waitForSocket(listener, events: Int16(POLLIN), operation: "等待本机 HTTP 连接")
        let server = accept(listener, nil, nil)
        guard server >= 0 else { throw socketFailure("接收本机 HTTP 连接") }
        defer { close(server) }
        try configureSocket(server)

        let request = Array("GET /loopback HTTP/1.1\r\nHost: 127.0.0.1:\(LiveCapture.demoPort)\r\nConnection: close\r\n\r\n".utf8)
        let body = "loopback lab ok\n"
        let response = Array(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n" + body).utf8)
        try sendBytes(request, on: client)
        try receiveBytes(request, on: server)
        try sendBytes(response, on: server)
        try receiveBytes(response, on: client)
    }

    private static func exchangeUDP() throws {
        let receiver = try openSocket(AF_INET6, SOCK_DGRAM)
        defer { close(receiver) }
        let sender = try openSocket(AF_INET6, SOCK_DGRAM)
        defer { close(sender) }

        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = LiveCapture.demoPort.bigEndian
        address.sin6_addr = in6addr_loopback
        try bindSocket(receiver, to: &address)

        let payload = Array("EX1A local IPv6 UDP".utf8)
        let sent = withSocketAddress(&address) { target, length in
            payload.withUnsafeBytes { sendto(sender, $0.baseAddress, $0.count, 0, target, length) }
        }
        guard sent == payload.count else { throw socketFailure("发送本机 IPv6 UDP") }
        var received = [UInt8](repeating: 0, count: payload.count + 1)
        let count = received.withUnsafeMutableBytes { recv(receiver, $0.baseAddress, $0.count, 0) }
        guard count >= 0 else { throw socketFailure("接收本机 IPv6 UDP") }
        guard received.prefix(count).elementsEqual(payload) else {
            throw Failure("本机 IPv6 UDP 校验失败")
        }
    }

    private static func openSocket(_ domain: Int32, _ type: Int32) throws -> Int32 {
        let descriptor = socket(domain, type, 0)
        guard descriptor >= 0 else { throw socketFailure("创建本机套接字") }
        do {
            try configureSocket(descriptor)
            return descriptor
        } catch {
            close(descriptor)
            throw error
        }
    }

    private static func configureSocket(_ descriptor: Int32) throws {
        let timeout = timeval(tv_sec: 2, tv_usec: 0)
        try setOption(descriptor, SO_RCVTIMEO, timeout)
        try setOption(descriptor, SO_SNDTIMEO, timeout)
        try setOption(descriptor, SO_NOSIGPIPE, Int32(1))
    }

    private static func setOption<Value>(_ descriptor: Int32, _ option: Int32, _ value: Value) throws {
        let result = withUnsafePointer(to: value) {
            setsockopt(descriptor, SOL_SOCKET, option, $0, socklen_t(MemoryLayout<Value>.size))
        }
        guard result == 0 else { throw socketFailure("设置套接字选项") }
    }

    private static func withSocketAddress<Address, Result>(
        _ address: inout Address, _ use: (UnsafePointer<sockaddr>, socklen_t) -> Result
    ) -> Result {
        let length = socklen_t(MemoryLayout<Address>.size)
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { use($0, length) }
        }
    }

    private static func bindSocket<Address>(_ descriptor: Int32, to address: inout Address) throws {
        let result = withSocketAddress(&address) { bind(descriptor, $0, $1) }
        guard result == 0 else { throw socketFailure("绑定本机演示端口 \(LiveCapture.demoPort)") }
    }

    private static func connectSocket(_ descriptor: Int32, to address: inout sockaddr_in) throws {
        let previousFlags = fcntl(descriptor, F_GETFL)
        guard previousFlags >= 0, fcntl(descriptor, F_SETFL, previousFlags | O_NONBLOCK) == 0 else {
            throw socketFailure("设置本机 HTTP 连接模式")
        }
        let result = withSocketAddress(&address) { connect(descriptor, $0, $1) }
        if result != 0 {
            guard errno == EINPROGRESS else { throw socketFailure("连接本机 HTTP") }
            try waitForSocket(descriptor, events: Int16(POLLOUT), operation: "连接本机 HTTP")
            var connectionError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &connectionError, &length) == 0 else {
                throw socketFailure("检查本机 HTTP 连接")
            }
            guard connectionError == 0 else { throw socketFailure("连接本机 HTTP", number: connectionError) }
        }
        guard fcntl(descriptor, F_SETFL, previousFlags) == 0 else {
            throw socketFailure("恢复本机 HTTP 连接模式")
        }
    }

    private static func waitForSocket(_ descriptor: Int32, events: Int16, operation: String) throws {
        var entry = pollfd(fd: descriptor, events: events, revents: 0)
        let result = poll(&entry, 1, 2_000)
        guard result > 0 else {
            throw result == 0 ? Failure("\(operation)超时") : socketFailure(operation)
        }
    }

    private static func sendBytes(_ bytes: [UInt8], on descriptor: Int32) throws {
        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = send(descriptor, buffer.baseAddress?.advanced(by: offset), buffer.count - offset, 0)
                guard count > 0 else { throw socketFailure("发送本机 HTTP") }
                offset += count
            }
        }
    }

    private static func receiveBytes(_ expected: [UInt8], on descriptor: Int32) throws {
        var received = [UInt8](repeating: 0, count: expected.count)
        try received.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let count = recv(descriptor, buffer.baseAddress?.advanced(by: offset), buffer.count - offset, 0)
                guard count >= 0 else { throw socketFailure("接收本机 HTTP") }
                guard count > 0 else { throw Failure("本机 HTTP 对端提前关闭") }
                offset += count
            }
        }
        guard received == expected else { throw Failure("本机 HTTP 校验失败") }
    }

    private static func ping(_ executable: String, arguments: [String]) throws {
        let command = Process()
        command.executableURL = URL(fileURLWithPath: executable)
        command.arguments = arguments
        command.standardOutput = FileHandle.nullDevice
        command.standardError = FileHandle.nullDevice
        let completed = DispatchSemaphore(value: 0)
        command.terminationHandler = { _ in completed.signal() }
        try command.run()
        guard completed.wait(timeout: .now() + .seconds(3)) == .success else {
            if command.isRunning { command.terminate() }
            throw Failure("本机 ICMP 演示超时")
        }
        guard command.terminationStatus == 0 else {
            throw Failure("本机 ICMP 演示失败（\(executable) 退出码 \(command.terminationStatus)）")
        }
    }

    private static func socketFailure(_ operation: String, number: Int32 = errno) -> Failure {
        Failure("\(operation)失败（\(String(cString: strerror(number)))）")
    }
}
