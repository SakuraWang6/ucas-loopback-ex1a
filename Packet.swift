import Darwin
import Foundation

struct CapturedFrame {
    let timestamp: Date
    let bytes: Data
    let originalLength: Int
    let linkType: Int32
}

enum ProtocolFilter: String, CaseIterable {
    case all = "全部"
    case http = "HTTP"
    case tcp = "TCP"
    case udp = "UDP"
    case ipv4 = "IPv4"
    case ipv6 = "IPv6"
    case icmp = "ICMP"
}

struct Packet {
    let frame: CapturedFrame
    let source: String
    let destination: String
    let protocolName: String
    let summary: String
    let details: String
    let flowKey: String?
    fileprivate let labels: Set<ProtocolFilter>

    func matches(_ filter: ProtocolFilter) -> Bool {
        filter == .all || labels.contains(filter)
    }
}

enum PacketDecoder {
    static func decode(_ frame: CapturedFrame) -> Packet {
        Decoder(frame: frame).decode()
    }
}

private struct Decoder {
    // HTTP methods use the token grammar in RFC 9110, Section 5.6.2.
    private static let httpTokenCharacters = Set(
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&'*+-.^_`|~".utf8
    )

    struct NetworkHeader {
        let family: ProtocolFilter
        let source: String
        let destination: String
        let protocolNumber: UInt8
        let start: Int?
        let end: Int
        let details: [String]
        let note: String?
    }

    let frame: CapturedFrame
    let bytes: [UInt8]
    let captureDetails: [String]

    init(frame: CapturedFrame) {
        self.frame = frame
        bytes = Array(frame.bytes)
        captureDetails = [
            "捕获帧",
            "记录长度 \(frame.bytes.count) 字节 · 原始长度 \(frame.originalLength) 字节",
            "链路类型 \(frame.linkType)"
        ]
    }

    func decode() -> Packet {
        // libpcap on macOS lo0 uses DLT_NULL, with a native-endian family tag.
        guard frame.linkType == 0 else {
            return packet(name: "未知链路", summary: "当前解析器支持 DLT_NULL")
        }
        guard bytes.count >= 4 else {
            return packet(name: "不完整", summary: "回环链路头不足 4 字节")
        }
        let family = bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        let ip: NetworkHeader?
        switch family {
        case UInt32(AF_INET):
            ip = ipv4()
        case UInt32(AF_INET6):
            ip = ipv6()
        default:
            return packet(name: "未知协议", summary: "回环地址族 \(family)")
        }
        guard let ip else {
            return packet(name: "不完整", summary: "IP 头部不完整或长度无效")
        }

        let details = ["", "回环链路 · DLT_NULL", "地址族 \(family)", ""] + ip.details
        let transport: ProtocolFilter?
        switch (ip.family, ip.protocolNumber) {
        case (_, 6): transport = .tcp
        case (_, 17): transport = .udp
        case (.ipv4, 1), (.ipv6, 58): transport = .icmp
        default: transport = nil
        }
        guard let transport else {
            return packet(source: ip.source, destination: ip.destination,
                          name: ip.family.rawValue, summary: ip.note ?? "上层协议 \(ip.protocolNumber)",
                          details: details, labels: [ip.family])
        }

        let name = transport == .icmp && ip.family == .ipv6 ? "ICMPv6" : transport.rawValue
        let labels: Set<ProtocolFilter> = [ip.family, transport]
        guard let start = ip.start else {
            return packet(source: ip.source, destination: ip.destination,
                          name: name, summary: ip.note ?? "上层头部不可用",
                          details: details, labels: labels)
        }
        let result: Packet?
        switch transport {
        case .tcp:
            result = tcp(ip, start: start, details: details, labels: labels)
        case .udp:
            result = udp(ip, start: start, details: details, labels: labels)
        case .icmp:
            result = icmp(ip, start: start, name: name, details: details, labels: labels)
        default:
            result = nil
        }
        return result ?? packet(source: ip.source, destination: ip.destination,
                                name: name, summary: "\(name) 头部不完整或长度无效",
                                details: details, labels: labels)
    }

    private func ipv4() -> NetworkHeader? {
        let start = 4
        guard bytes.count >= start + 20, bytes[start] >> 4 == 4 else { return nil }
        let headerLength = Int(bytes[start] & 0x0f) * 4
        let totalLength = Int(u16(start + 2))
        guard headerLength >= 20, totalLength >= headerLength else { return nil }

        let end = min(bytes.count, start + totalLength)
        let source = address(start + 12, length: 4, family: AF_INET)
        let destination = address(start + 16, length: 4, family: AF_INET)
        let flagsAndOffset = u16(start + 6)
        let fragmentOffset = Int(flagsAndOffset & 0x1fff) * 8
        let moreFragments = flagsAndOffset & 0x2000 != 0
        let note: String?
        if fragmentOffset > 0 {
            note = "非首个 IPv4 分片 · 偏移 \(fragmentOffset) 字节"
        } else if start + headerLength > end {
            note = "IPv4 选项区不完整"
        } else {
            note = nil
        }
        var details = [
            "互联网层 · IPv4",
            "源地址 \(source) · 目的地址 \(destination)",
            "头部 \(headerLength) 字节 · 总长度 \(totalLength) 字节",
            "生存时间 \(bytes[start + 8]) · 协议号 \(bytes[start + 9])",
            "标识 \(u16(start + 4)) · 分片偏移 \(fragmentOffset) 字节 · MF \(moreFragments ? 1 : 0)"
        ]
        if end < start + totalLength { details.append("声明长度超过捕获范围") }
        if let note { details.append(note) }
        return NetworkHeader(family: .ipv4, source: source, destination: destination,
                             protocolNumber: bytes[start + 9], start: note == nil ? start + headerLength : nil,
                             end: end, details: details, note: note)
    }

    private func ipv6() -> NetworkHeader? {
        let start = 4
        guard bytes.count >= start + 40, bytes[start] >> 4 == 6 else { return nil }

        let source = address(start + 8, length: 16, family: AF_INET6)
        let destination = address(start + 24, length: 16, family: AF_INET6)
        let payloadLength = Int(u16(start + 4))
        let end = min(bytes.count, start + 40 + payloadLength)
        var next = bytes[start + 6]
        var offset = start + 40
        var details = [
            "互联网层 · IPv6",
            "源地址 \(source) · 目的地址 \(destination)",
            "载荷长度 \(payloadLength) 字节 · 跳数限制 \(bytes[start + 7]) · 首个下一头部 \(next)"
        ]
        if end < start + 40 + payloadLength { details.append("声明长度超过捕获范围") }

        var extensionCount = 0
        var note: String?
        while [0, 43, 44, 51, 60].contains(next) {
            guard extensionCount < 8, offset + 2 <= end else {
                note = extensionCount == 8 ? "IPv6 扩展头超过解析上限" : "IPv6 扩展头不完整"
                break
            }
            let kind = next
            let length: Int
            switch kind {
            case 44: length = 8
            case 51: length = (Int(bytes[offset + 1]) + 2) * 4
            default: length = (Int(bytes[offset + 1]) + 1) * 8
            }
            guard offset + length <= end else {
                note = "IPv6 扩展头不完整"
                break
            }
            next = bytes[offset]
            details.append("扩展头 \(kind) · 长度 \(length) 字节 · 下一头部 \(next)")
            if kind == 44 {
                let fragmentOffset = Int(u16(offset + 2) & 0xfff8)
                let moreFragments = u16(offset + 2) & 1
                details.append("分片偏移 \(fragmentOffset) 字节 · M \(moreFragments)")
                if fragmentOffset != 0 {
                    note = "非首个 IPv6 分片 · 偏移 \(fragmentOffset) 字节"
                    break
                }
            }
            offset += length
            extensionCount += 1
        }
        if let note { details.append(note) }
        return NetworkHeader(family: .ipv6, source: source, destination: destination,
                             protocolNumber: next, start: note == nil ? offset : nil,
                             end: end, details: details, note: note)
    }

    private func tcp(_ ip: NetworkHeader, start: Int, details: [String], labels: Set<ProtocolFilter>) -> Packet? {
        guard start + 20 <= ip.end else { return nil }
        let headerLength = Int(bytes[start + 12] >> 4) * 4
        guard headerLength >= 20, start + headerLength <= ip.end else { return nil }

        let source = endpoint(ip.source, port: u16(start), ipv6: ip.family == .ipv6)
        let destination = endpoint(ip.destination, port: u16(start + 2), ipv6: ip.family == .ipv6)
        let flags = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
            .enumerated().compactMap { bit, name in bytes[start + 13] & (1 << bit) == 0 ? nil : name }
        let flagText = flags.isEmpty ? "无标志" : flags.joined(separator: ", ")
        let payloadStart = start + headerLength
        let payloadLength = ip.end - payloadStart
        let line = httpStartLine(start: payloadStart, end: ip.end)
        let flow = [source, destination].sorted().joined(separator: " ↔ ")
        var details = details + [
            "", "传输层 · TCP",
            "源端口 \(u16(start)) · 目的端口 \(u16(start + 2))",
            "序号 \(u32(start + 4)) · 确认号 \(u32(start + 8))",
            "头部 \(headerLength) 字节 · 窗口 \(u16(start + 14)) · 标志 \(flagText)",
            "捕获的 TCP 载荷 \(payloadLength) 字节"
        ]
        var labels = labels
        if let line {
            labels.insert(.http)
            details += ["", "应用层 · HTTP", line]
        }
        return packet(source: source, destination: destination, name: line == nil ? "TCP" : "HTTP",
                      summary: line ?? "\(flagText) · 载荷 \(payloadLength) 字节",
                      details: details, flowKey: flow, labels: labels)
    }

    private func udp(_ ip: NetworkHeader, start: Int, details: [String], labels: Set<ProtocolFilter>) -> Packet? {
        guard start + 8 <= ip.end else { return nil }
        let length = Int(u16(start + 4))
        guard length >= 8 else { return nil }
        let sourcePort = u16(start)
        let destinationPort = u16(start + 2)
        let capturedPayload = min(length, ip.end - start) - 8
        return packet(
            source: endpoint(ip.source, port: sourcePort, ipv6: ip.family == .ipv6),
            destination: endpoint(ip.destination, port: destinationPort, ipv6: ip.family == .ipv6),
            name: "UDP", summary: "载荷 \(capturedPayload) 字节",
            details: details + [
                "", "传输层 · UDP",
                "源端口 \(sourcePort) · 目的端口 \(destinationPort)",
                "长度字段 \(length) 字节 · 捕获的 UDP 载荷 \(capturedPayload) 字节",
                "校验和 \(String(format: "0x%04X", u16(start + 6)))"
            ], labels: labels
        )
    }

    private func icmp(_ ip: NetworkHeader, start: Int, name: String, details: [String],
                      labels: Set<ProtocolFilter>) -> Packet? {
        guard start + 4 <= ip.end else { return nil }
        let type = bytes[start]
        let code = bytes[start + 1]
        let echo: String?
        switch (ip.family, type) {
        case (.ipv4, 8), (.ipv6, 128): echo = "回显请求"
        case (.ipv4, 0), (.ipv6, 129): echo = "回显应答"
        default: echo = nil
        }
        var details = details + [
            "", "互联网层控制报文 · \(name)",
            "类型 \(type) · 代码 \(code) · 校验和 \(String(format: "0x%04X", u16(start + 2)))"
        ]
        if echo != nil, start + 8 <= ip.end {
            details.append("回显标识符 \(u16(start + 4)) · 序号 \(u16(start + 6))")
        }
        return packet(source: ip.source, destination: ip.destination, name: name,
                      summary: echo ?? "类型 \(type) · 代码 \(code)", details: details, labels: labels)
    }

    private func httpStartLine(start: Int, end: Int) -> String? {
        let scanEnd = min(end, start + 512)
        guard start + 2 <= scanEnd,
              let lineFeed = bytes[start..<scanEnd].firstIndex(of: 10),
              lineFeed > start, bytes[lineFeed - 1] == 13 else { return nil }
        let fieldBytes = bytes[start..<(lineFeed - 1)]
        guard fieldBytes.allSatisfy({ (32...126).contains($0) }) else { return nil }
        let line = String(decoding: fieldBytes, as: UTF8.self)
        let fields = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard fields.count == 3 else { return nil }

        let versions: Set<Substring> = ["HTTP/1.0", "HTTP/1.1"]
        if versions.contains(fields[0]), fields[1].utf8.count == 3,
           fields[1].utf8.allSatisfy({ (48...57).contains($0) }),
           let status = Int(fields[1]), (100...599).contains(status) {
            return line
        }
        let method = fields[0]
        if !method.isEmpty, method.utf8.allSatisfy(Self.httpTokenCharacters.contains),
           !fields[1].isEmpty, versions.contains(fields[2]) {
            return line
        }
        return nil
    }

    private func endpoint(_ host: String, port: UInt16, ipv6: Bool) -> String {
        ipv6 ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    private func address(_ offset: Int, length: Int, family: Int32) -> String {
        let address = Array(bytes[offset..<(offset + length)])
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let converted = address.withUnsafeBytes { octets in
            buffer.withUnsafeMutableBufferPointer { chars in
                inet_ntop(family, octets.baseAddress, chars.baseAddress, socklen_t(chars.count)) != nil
            }
        }
        guard converted else { return "—" }
        let end = buffer.firstIndex(of: 0) ?? buffer.count
        return String(decoding: buffer[..<end].map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    private func u16(_ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    private func u32(_ offset: Int) -> UInt32 {
        UInt32(u16(offset)) << 16 | UInt32(u16(offset + 2))
    }

    private func packet(source: String = "—", destination: String = "—", name: String, summary: String,
                        details: [String] = [], flowKey: String? = nil, labels: Set<ProtocolFilter> = []) -> Packet {
        Packet(frame: frame, source: source, destination: destination, protocolName: name, summary: summary,
               details: (captureDetails + details).joined(separator: "\n"), flowKey: flowKey, labels: labels)
    }
}
