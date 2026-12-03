import Foundation

private struct TestFailure: LocalizedError {
    let errorDescription: String?

    init(_ message: String) {
        errorDescription = message
    }
}

private final class CaptureResults {
    private let lock = NSLock()
    private var frames: [CapturedFrame] = []
    private var error: String?

    func append(_ frame: CapturedFrame) {
        lock.lock()
        frames.append(frame)
        lock.unlock()
    }

    func record(error: String) {
        lock.lock()
        self.error = error
        lock.unlock()
    }

    func snapshot() throws -> [CapturedFrame] {
        lock.lock()
        defer { lock.unlock() }
        if let error { throw TestFailure(error) }
        return frames
    }
}

private func isHTTPExchange(_ packets: [Packet]) -> Bool {
    packets.contains { request in
        guard request.matches(.http), let flowKey = request.flowKey else { return false }
        return packets.contains { response in
            response.matches(.http) && response.flowKey == flowKey
                && response.source == request.destination && response.destination == request.source
        }
    }
}

private func hasTestTraffic(_ packets: [Packet], _ first: ProtocolFilter, _ second: ProtocolFilter) -> Bool {
    packets.contains { $0.matches(first) && $0.matches(second) }
}

func runSelfTest() throws {
    try runHTTPDecoderRegression()

    let results = CaptureResults()
    let capture = try LiveCapture()
    capture.start(onPacket: results.append, onError: results.record)
    defer { capture.stop() }

    try DemoTraffic.run()
    let deadline = Date().addingTimeInterval(3)
    var packets: [Packet] = []
    repeat {
        Thread.sleep(forTimeInterval: 0.05)
        packets = try results.snapshot().map(PacketDecoder.decode)
    } while Date() < deadline && (!isHTTPExchange(packets) || !hasTestTraffic(packets, .udp, .ipv6)
        || !hasTestTraffic(packets, .icmp, .ipv4) || !hasTestTraffic(packets, .icmp, .ipv6))

    let counts = ProtocolFilter.allCases.map { filter in
        (filter, packets.filter { $0.matches(filter) }.count)
    }
    for (filter, count) in counts {
        print("\(filter.rawValue)\t\(count)")
        guard count > 0 else { throw TestFailure("未捕获到 \(filter.rawValue) 测试报文") }
    }
    guard isHTTPExchange(packets) else { throw TestFailure("缺少同一条 TCP 流的双向 HTTP 报文") }
    guard hasTestTraffic(packets, .udp, .ipv6) else {
        throw TestFailure("未捕获到 IPv6 UDP")
    }
    guard hasTestTraffic(packets, .icmp, .ipv4), hasTestTraffic(packets, .icmp, .ipv6) else {
        throw TestFailure("缺少 IPv4 或 IPv6 的 ICMP 回显报文")
    }
    guard packets.filter({ $0.matches(.http) }).allSatisfy({ $0.matches(.tcp) && $0.matches(.ipv4) }),
          packets.filter({ $0.matches(.udp) }).allSatisfy({ !$0.matches(.tcp) }),
          packets.allSatisfy({ $0.frame.bytes.count <= $0.frame.originalLength }) else {
        throw TestFailure("协议过滤或报文长度有矛盾")
    }
    print("IPv4 HTTP 请求和响应同属双向 TCP 流，IPv6 UDP 和两种 ICMP 均可筛选")

    var truncatedCount = 0
    for packet in packets {
        let frame = packet.frame
        for length in 0..<frame.bytes.count {
            let prefix = CapturedFrame(timestamp: frame.timestamp, bytes: Data(frame.bytes.prefix(length)),
                                       originalLength: frame.originalLength, linkType: frame.linkType)
            let decoded = PacketDecoder.decode(prefix)
            guard decoded.matches(.all) else { throw TestFailure("截断报文未保留在全部列表") }
            truncatedCount += 1
        }
    }
    print("截断边界检查通过（\(truncatedCount) 个前缀）")
}
