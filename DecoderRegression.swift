import Darwin
import Foundation

private struct DecoderRegressionFailure: LocalizedError {
    let errorDescription: String?

    init(_ message: String) { errorDescription = message }
}

func runHTTPDecoderRegression() throws {
    let examples: [(line: String, matchesHTTP: Bool)] = [
        ("PROPFIND /dav/ HTTP/1.1\r\n", true),
        ("SAMPLE+EXT / HTTP/1.0\r\n", true),
        ("GET / HTTP/1.1\r\n", true),
        ("HTTP/1.1 207 Multi-Status\r\n", true),
        ("BAD@METHOD / HTTP/1.1\r\n", false),
        (" / HTTP/1.1\r\n", false),
        ("PROPFIND /dav/ HTTP/1.1\r", false),
    ]
    for example in examples {
        let packet = PacketDecoder.decode(httpRegressionFrame(payload: example.line))
        guard packet.matches(.tcp), packet.matches(.http) == example.matchesHTTP else {
            let line = example.line.trimmingCharacters(in: .newlines)
            throw DecoderRegressionFailure("HTTP 起始行归类错误（\(line)）")
        }
    }
    print("HTTP 起始行解析回归检查通过（\(examples.count) 例）")
}

private func httpRegressionFrame(payload: String) -> CapturedFrame {
    // Synthetic DLT_NULL + IPv4 + TCP frame, decoded in memory.
    var bytes = withUnsafeBytes(of: UInt32(AF_INET)) { Data($0) }
    let length = UInt16(40 + payload.utf8.count)
    let ip: [UInt8] = [
        0x45, 0, UInt8(length >> 8), UInt8(truncatingIfNeeded: length),
        0, 0, 0, 0, 64, 6, 0, 0,
        127, 0, 0, 1, 127, 0, 0, 1,
    ]
    let tcp: [UInt8] = [
        0xC0, 1, 0xBC, 0x3F, 0, 0, 0, 1, 0, 0, 0, 1,
        0x50, 0x18, 0, 0, 0, 0, 0, 0,
    ]
    bytes.append(contentsOf: ip)
    bytes.append(contentsOf: tcp)
    bytes.append(contentsOf: payload.utf8)
    return CapturedFrame(timestamp: Date(timeIntervalSince1970: 0), bytes: bytes,
                         originalLength: bytes.count, linkType: 0)
}
