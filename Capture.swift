import CLibpcap
import Foundation

private struct CaptureError: LocalizedError {
    let errorDescription: String?

    init(_ operation: String, _ detail: String) {
        errorDescription = "\(operation)失败（\(detail)）"
    }
}

final class LiveCapture {
    static let demoPort: UInt16 = 48191

    private let queue = DispatchQueue(label: "edu.ucas.ex1a.capture", qos: .userInitiated)
    private let queueKey = DispatchSpecificKey<Bool>()
    private let linkType: Int32
    private var handle: OpaquePointer?
    private var timer: DispatchSourceTimer?

    init() throws {
        var errorBuffer = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        guard let capture = pcap_create("lo0", &errorBuffer) else {
            throw CaptureError("创建 lo0 抓包会话", String(cString: errorBuffer))
        }
        var keepHandle = false
        defer { if !keepHandle { pcap_close(capture) } }

        try Self.configure(pcap_set_snaplen(capture, 4096), "设置抓包长度")
        try Self.configure(pcap_set_promisc(capture, 0), "关闭混杂模式")
        try Self.configure(pcap_set_timeout(capture, 100), "设置读取超时")
        try Self.configure(pcap_set_immediate_mode(capture, 1), "启用即时读取")
        if pcap_activate(capture) < 0 {
            throw CaptureError("启用 lo0 抓包", String(cString: pcap_geterr(capture)))
        }
        guard pcap_setnonblock(capture, 1, &errorBuffer) == 0 else {
            throw CaptureError("启用非阻塞读取", String(cString: errorBuffer))
        }

        var filter = bpf_program()
        let port = Self.demoPort
        let transport = "(tcp port \(port) or udp port \(port))"
        let ipv4 = "(ip and src host 127.0.0.1 and dst host 127.0.0.1 and (\(transport) or icmp))"
        let ipv6 = "(ip6 and src host ::1 and dst host ::1 and (\(transport) or icmp6))"
        guard pcap_compile(capture, &filter, "\(ipv4) or \(ipv6)", 1, PCAP_NETMASK_UNKNOWN) == 0 else {
            throw CaptureError("编译回环 BPF 过滤器", String(cString: pcap_geterr(capture)))
        }
        defer { pcap_freecode(&filter) }
        guard pcap_setfilter(capture, &filter) == 0 else {
            throw CaptureError("安装回环 BPF 过滤器", String(cString: pcap_geterr(capture)))
        }

        linkType = pcap_datalink(capture)
        handle = capture
        queue.setSpecific(key: queueKey, value: true)
        keepHandle = true
    }

    deinit { stop() }

    func start(onPacket: @escaping (CapturedFrame) -> Void, onError: @escaping (String) -> Void) {
        onCaptureQueue {
            guard handle != nil, timer == nil else { return }

            let reader = DispatchSource.makeTimerSource(queue: queue)
            reader.schedule(deadline: .now(), repeating: .milliseconds(25), leeway: .milliseconds(5))
            reader.setEventHandler { [weak self] in
                guard let self else { return }
                let (frames, error) = self.readBatch()
                for frame in frames {
                    guard self.handle != nil else { return }
                    onPacket(frame)
                }
                if let error, self.handle != nil {
                    self.stop()
                    onError(error)
                }
            }
            timer = reader
            reader.resume()
        }
    }

    // Keep delivery and teardown on one queue so callers can drain their inbox after stop returns.
    func stop() {
        onCaptureQueue {
            timer?.cancel()
            timer = nil
            if let handle {
                pcap_close(handle)
                self.handle = nil
            }
        }
    }

    private func onCaptureQueue(_ action: () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) == true {
            action()
        } else {
            queue.sync(execute: action)
        }
    }

    private func readBatch() -> ([CapturedFrame], String?) {
        guard let handle else { return ([], nil) }

        var frames: [CapturedFrame] = []
        for _ in 0..<128 {
            var header: UnsafeMutablePointer<pcap_pkthdr>?
            var bytes: UnsafePointer<UInt8>?
            switch pcap_next_ex(handle, &header, &bytes) {
            case 1:
                guard let header, let bytes else { continue }
                let value = header.pointee
                let seconds = Double(value.ts.tv_sec) + Double(value.ts.tv_usec) / 1_000_000
                frames.append(CapturedFrame(
                    timestamp: Date(timeIntervalSince1970: seconds),
                    bytes: Data(bytes: bytes, count: Int(value.caplen)),
                    originalLength: Int(value.len),
                    linkType: linkType
                ))
            case 0:
                return (frames, nil)
            default:
                let error = CaptureError("读取回环数据包", String(cString: pcap_geterr(handle)))
                return (frames, error.localizedDescription)
            }
        }
        return (frames, nil)
    }

    private static func configure(_ status: Int32, _ operation: String) throws {
        if status != 0 {
            throw CaptureError(operation, String(cString: pcap_statustostr(status)))
        }
    }
}
