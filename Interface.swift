import AppKit
import Foundation

private enum Palette {
    static let header = NSColor(srgbRed: 0.07, green: 0.19, blue: 0.20, alpha: 1)
    static let accent = NSColor(srgbRed: 0.81, green: 0.91, blue: 0.58, alpha: 1)
    static let hint = NSColor(srgbRed: 0.73, green: 0.82, blue: 0.78, alpha: 1)
    static let canvas = NSColor(srgbRed: 0.95, green: 0.97, blue: 0.95, alpha: 1)
    static let outline = NSColor(srgbRed: 0.82, green: 0.87, blue: 0.84, alpha: 1)
    static let green = NSColor(srgbRed: 0.12, green: 0.37, blue: 0.29, alpha: 1)
    static let gray = NSColor(srgbRed: 0.32, green: 0.39, blue: 0.37, alpha: 1)
    static let red = NSColor(srgbRed: 0.61, green: 0.22, blue: 0.17, alpha: 1)
}

private final class CaptureInbox {
    private let lock = NSLock()
    private var pending: [Packet] = []
    private var error: String?
    private var dropped = 0

    func append(_ packet: Packet) {
        lock.lock()
        defer { lock.unlock() }
        guard pending.count < 512 else {
            dropped += 1
            return
        }
        pending.append(packet)
    }

    func fail(_ reason: String) {
        lock.lock()
        error = reason
        lock.unlock()
    }

    func discardPackets() {
        lock.lock()
        pending.removeAll(keepingCapacity: true)
        dropped = 0
        lock.unlock()
    }

    func drain() -> (packets: [Packet], error: String?, dropped: Int) {
        lock.lock()
        defer { lock.unlock() }
        let received = (pending, error, dropped)
        pending = []
        error = nil
        dropped = 0
        return received
    }
}

private final class CaptureWindow: NSWindowController, NSTableViewDataSource, NSTableViewDelegate {
    private struct Entry {
        let number: Int
        let packet: Packet
    }

    private let startButton = NSButton(title: "开始抓包", target: nil, action: nil)
    private let demoButton = NSButton(title: "生成测试流量", target: nil, action: nil)
    private let stopButton = NSButton(title: "停止", target: nil, action: nil)
    private let clearButton = NSButton(title: "清空", target: nil, action: nil)
    private let focusButton = NSButton(title: "追踪选中 TCP 流", target: nil, action: nil)
    private let resetButton = NSButton(title: "退出流追踪", target: nil, action: nil)
    private let filterPicker = NSPopUpButton(frame: .zero, pullsDown: false)
    private let table = NSTableView()
    private let details = NSTextView()
    private let bytes = NSTextView()
    private let status = NSTextField(labelWithString: "")
    private let count = NSTextField(labelWithString: "")
    private let flowLabel = NSTextField(labelWithString: "")
    private let emptyLabel = NSTextField(labelWithString: "")
    private let clock = DateFormatter()

    private var capture: LiveCapture?
    private var inbox: CaptureInbox?
    private var timer: Timer?
    private var entries: [Entry] = []
    private var visible: [Entry] = []
    private var nextNumber = 1
    private var dropped = 0
    private var flowKey: String?
    private var generating = false
    private var demoFailure: String?
    private var refreshingRows = false
    private var displayedNumber: Int?

    private let logLimit = 1_500
    private let columns: [(id: String, title: String, width: CGFloat)] = [
        ("number", "序号", 58), ("time", "时间", 116),
        ("source", "源端点", 150), ("destination", "目的端点", 150),
        ("protocol", "协议", 78), ("length", "字节", 65),
        ("summary", "摘要", 358)
    ]

    private var filter: ProtocolFilter {
        ProtocolFilter.allCases[max(0, filterPicker.indexOfSelectedItem)]
    }

    init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1170, height: 760),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        super.init(window: window)
        window.title = "实验 1A · 回环数据包分析器"
        window.appearance = NSAppearance(named: .aqua)
        window.contentMinSize = NSSize(width: 920, height: 680)
        window.tabbingMode = .disallowed
        window.center()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm:ss.SSS"
        configureInterface(window)
        setStatus("就绪", color: Palette.gray)
        refreshRows()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("Use init()") }

    private func configureInterface(_ window: NSWindow) {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = Palette.canvas.cgColor
        window.contentView = root

        let header = NSView()
        header.wantsLayer = true
        header.layer?.backgroundColor = Palette.header.cgColor
        let title = label("回环数据包分析器", size: 29, weight: .semibold, color: .white)
        let context = label("macOS 回环接口 lo0  ·  本机测试流量", size: 13, color: Palette.hint)
        let port = label("TCP / UDP \(LiveCapture.demoPort)", size: 14, weight: .semibold, color: Palette.accent)
        port.font = .monospacedSystemFont(ofSize: 14, weight: .semibold)
        let headerBody = NSStackView(views: [title, context])
        headerBody.orientation = .vertical
        headerBody.alignment = .leading
        headerBody.spacing = 5
        let headerRow = NSStackView(views: [headerBody, NSView(), port])
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 20
        pin(headerRow, in: header, horizontal: 22, vertical: 17)

        configure(startButton, action: #selector(startCapture))
        startButton.keyEquivalent = "\r"
        configure(demoButton, action: #selector(generateTraffic))
        configure(stopButton, action: #selector(stopCapture))
        configure(clearButton, action: #selector(clearLog))
        configure(focusButton, action: #selector(focusFlow))
        configure(resetButton, action: #selector(resetFlow))
        filterPicker.addItems(withTitles: ProtocolFilter.allCases.map(\.rawValue))
        filterPicker.target = self
        filterPicker.action = #selector(changeFilter)
        filterPicker.setAccessibilityLabel("协议过滤")
        filterPicker.widthAnchor.constraint(equalToConstant: 96).isActive = true

        flowLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        flowLabel.textColor = Palette.green
        flowLabel.lineBreakMode = .byTruncatingMiddle
        flowLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let controls = NSStackView(views: [
            startButton, demoButton, stopButton, clearButton, NSView(),
            label("协议", size: 12, weight: .semibold), filterPicker, focusButton, resetButton
        ])
        controls.alignment = .centerY
        controls.spacing = 8
        controls.setCustomSpacing(14, after: clearButton)
        status.font = .systemFont(ofSize: 12, weight: .medium)
        status.lineBreakMode = .byTruncatingTail
        status.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        count.font = .monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        count.textColor = Palette.gray
        count.alignment = .right
        let statusRow = NSStackView(views: [status, flowLabel, NSView(), count])
        statusRow.alignment = .centerY
        statusRow.spacing = 14

        let packetTable = makeTable()
        let detailView = makeInspector(
            title: "报文详情",
            subtitle: "链路层、网络层与上层协议字段",
            text: details
        )
        let hexView = makeInspector(
            title: "原始字节",
            subtitle: "偏移、十六进制与可打印字符",
            text: bytes
        )
        let inspector = NSStackView(views: [detailView, hexView])
        inspector.orientation = .horizontal
        inspector.distribution = .fill
        inspector.alignment = .top
        inspector.spacing = 12
        NSLayoutConstraint.activate([
            detailView.widthAnchor.constraint(equalTo: hexView.widthAnchor, multiplier: 0.88),
            detailView.heightAnchor.constraint(equalTo: inspector.heightAnchor),
            hexView.heightAnchor.constraint(equalTo: inspector.heightAnchor)
        ])
        let workspace = NSView()
        for view in [controls, statusRow, packetTable, inspector] {
            view.translatesAutoresizingMaskIntoConstraints = false
            workspace.addSubview(view)
            NSLayoutConstraint.activate([
                view.leadingAnchor.constraint(equalTo: workspace.leadingAnchor, constant: 20),
                view.trailingAnchor.constraint(equalTo: workspace.trailingAnchor, constant: -20)
            ])
        }
        header.translatesAutoresizingMaskIntoConstraints = false
        workspace.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(header)
        root.addSubview(workspace)
        NSLayoutConstraint.activate([
            header.topAnchor.constraint(equalTo: root.topAnchor),
            header.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            header.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            workspace.topAnchor.constraint(equalTo: header.bottomAnchor),
            workspace.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            workspace.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            workspace.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            controls.topAnchor.constraint(equalTo: workspace.topAnchor, constant: 14),
            statusRow.topAnchor.constraint(equalTo: controls.bottomAnchor, constant: 9),
            statusRow.heightAnchor.constraint(equalToConstant: 18),
            packetTable.topAnchor.constraint(equalTo: statusRow.bottomAnchor, constant: 8),
            packetTable.heightAnchor.constraint(greaterThanOrEqualToConstant: 242),
            inspector.topAnchor.constraint(equalTo: packetTable.bottomAnchor, constant: 12),
            inspector.bottomAnchor.constraint(equalTo: workspace.bottomAnchor, constant: -18),
            inspector.heightAnchor.constraint(equalTo: workspace.heightAnchor, multiplier: 0.40)
        ])
        window.initialFirstResponder = startButton
    }

    private func configure(_ button: NSButton, action: Selector) {
        button.bezelStyle = .rounded
        button.controlSize = .regular
        button.target = self
        button.action = action
    }

    private func label(
        _ value: String,
        size: CGFloat,
        weight: NSFont.Weight = .regular,
        color: NSColor = Palette.header
    ) -> NSTextField {
        let field = NSTextField(labelWithString: value)
        field.font = .systemFont(ofSize: size, weight: weight)
        field.textColor = color
        return field
    }

    private func pin(_ view: NSView, in container: NSView, horizontal: CGFloat, vertical: CGFloat) {
        view.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(view)
        NSLayoutConstraint.activate([
            view.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: horizontal),
            view.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -horizontal),
            view.topAnchor.constraint(equalTo: container.topAnchor, constant: vertical),
            view.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -vertical)
        ])
    }

    private func card() -> NSView {
        let view = NSView()
        view.wantsLayer = true
        view.layer?.backgroundColor = NSColor.white.cgColor
        view.layer?.borderColor = Palette.outline.cgColor
        view.layer?.borderWidth = 1
        view.layer?.cornerRadius = 8
        view.layer?.masksToBounds = true
        return view
    }

    private func makeTable() -> NSView {
        table.style = .plain
        table.headerView = NSTableHeaderView()
        table.rowHeight = 24
        table.usesAlternatingRowBackgroundColors = true
        table.allowsMultipleSelection = false
        table.allowsColumnReordering = false
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.dataSource = self
        table.delegate = self
        table.setAccessibilityLabel("已捕获报文")
        for spec in columns {
            let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(spec.id))
            column.title = spec.title
            column.minWidth = spec.id == "summary" ? 102 : spec.width
            column.width = spec.width
            table.addTableColumn(column)
        }
        let container = card()
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        pin(scroll, in: container, horizontal: 1, vertical: 1)
        emptyLabel.font = .systemFont(ofSize: 14, weight: .medium)
        emptyLabel.textColor = Palette.gray
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(emptyLabel)
        NSLayoutConstraint.activate([
            emptyLabel.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: container.centerYAnchor)
        ])
        return container
    }

    private func makeInspector(title: String, subtitle: String, text: NSTextView) -> NSView {
        let container = card()
        let titleLabel = label(title, size: 14, weight: .semibold)
        let subtitleLabel = label(subtitle, size: 11, color: Palette.gray)
        let header = NSStackView(views: [titleLabel, NSView(), subtitleLabel])
        header.alignment = .centerY
        header.spacing = 10
        header.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(header)

        let scroll = NSScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        container.addSubview(scroll)
        text.isEditable = false
        text.isRichText = false
        text.isSelectable = true
        text.isVerticallyResizable = true
        text.autoresizingMask = [.width]
        text.textContainer?.widthTracksTextView = true
        text.textContainerInset = NSSize(width: 9, height: 6)
        text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        text.textColor = Palette.header
        text.drawsBackground = false
        text.setAccessibilityLabel(title)
        scroll.documentView = text

        NSLayoutConstraint.activate([
            header.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 14),
            header.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -14),
            header.topAnchor.constraint(equalTo: container.topAnchor, constant: 10),
            scroll.topAnchor.constraint(equalTo: header.bottomAnchor, constant: 4),
            scroll.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 1),
            scroll.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -1),
            scroll.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -1)
        ])
        return container
    }

    private func setStatus(_ message: String, color: NSColor = Palette.gray) {
        status.stringValue = message
        status.toolTip = message
        status.textColor = color
    }

    @objc private func startCapture() {
        guard capture == nil else { return }
        do {
            let live = try LiveCapture()
            let pending = CaptureInbox()
            capture = live
            inbox = pending
            live.start(
                onPacket: { [weak pending] frame in
                    pending?.append(PacketDecoder.decode(frame))
                },
                onError: { [weak pending] error in
                    pending?.fail(error)
                }
            )
            timer = Timer.scheduledTimer(withTimeInterval: 0.12, repeats: true) { [weak self] _ in
                self?.collectPackets()
            }
            setStatus("正在抓包 · lo0", color: Palette.green)
            updateControls()
        } catch {
            setStatus("抓包启动失败 · \(error.localizedDescription)", color: Palette.red)
            demoFailure = error.localizedDescription
        }
    }

    @objc func stopCapture() {
        finishCapture(message: "抓包已停止")
    }

    private func finishCapture(message: String, failed: Bool = false) {
        guard let live = capture else { return }
        live.stop()
        timer?.invalidate()
        timer = nil
        capture = nil
        collectPackets()
        inbox = nil
        setStatus(message, color: failed ? Palette.red : Palette.gray)
        updateControls()
    }

    @objc private func generateTraffic() {
        guard capture != nil, !generating else { return }
        demoFailure = nil
        generating = true
        setStatus("正在生成本机测试流量", color: Palette.green)
        updateControls()
        let session = inbox
        DispatchQueue.global(qos: .userInitiated).async { [weak self, weak session] in
            let failure: String?
            do {
                try DemoTraffic.run()
                failure = nil
            } catch {
                failure = error.localizedDescription
            }
            DispatchQueue.main.async { [weak self, weak session] in
                guard let self else { return }
                self.generating = false
                self.updateControls()
                guard let session, self.inbox === session else { return }
                self.demoFailure = failure
                if let failure {
                    self.setStatus("测试流量失败 · \(failure)", color: Palette.red)
                } else {
                    self.setStatus("正在抓包 · 测试流量已发送", color: Palette.green)
                }
            }
        }
    }

    private func collectPackets() {
        guard let result = inbox?.drain() else { return }
        for packet in result.packets {
            entries.append(Entry(number: nextNumber, packet: packet))
            nextNumber += 1
        }
        if entries.count > logLimit {
            entries.removeFirst(entries.count - logLimit)
        }
        dropped += result.dropped
        if !result.packets.isEmpty || result.dropped > 0 {
            refreshRows()
        }
        if let error = result.error {
            demoFailure = error
            finishCapture(message: "抓包异常 · \(error)", failed: true)
        }
    }

    @objc private func clearLog() {
        inbox?.discardPackets()
        entries.removeAll(keepingCapacity: true)
        nextNumber = 1
        dropped = 0
        flowKey = nil
        table.deselectAll(nil)
        refreshRows()
    }

    @objc private func changeFilter() { refreshRows() }

    @objc private func focusFlow() {
        guard let selected = selectedEntry, let key = selected.packet.flowKey else { return }
        flowKey = key
        filterPicker.selectItem(at: 0)
        refreshRows()
    }

    @objc private func resetFlow() {
        flowKey = nil
        refreshRows()
    }

    private var selectedEntry: Entry? {
        let row = table.selectedRow
        return visible.indices.contains(row) ? visible[row] : nil
    }

    private func refreshRows() {
        let selection = selectedEntry?.number
        let protocolFilter = filter
        visible = entries.filter { entry in
            entry.packet.matches(protocolFilter) && (flowKey == nil || entry.packet.flowKey == flowKey)
        }
        refreshingRows = true
        table.reloadData()
        if let selection, let index = visible.firstIndex(where: { $0.number == selection }) {
            table.selectRowIndexes(IndexSet(integer: index), byExtendingSelection: false)
        } else {
            table.deselectAll(nil)
        }
        refreshingRows = false

        emptyLabel.isHidden = !visible.isEmpty
        emptyLabel.stringValue = entries.isEmpty
            ? "开始抓包后，点击“生成测试流量”查看本机报文。"
            : "当前条件下没有匹配报文。"
        let lost = dropped == 0 ? "" : "  ·  队列溢出 \(dropped)"
        count.stringValue = "显示 \(visible.count)  /  保留 \(entries.count)  ·  接收 \(nextNumber - 1)\(lost)"
        flowLabel.stringValue = flowKey.map { "TCP 流 · \($0)" } ?? ""
        updateSelection()
    }

    private func updateControls() {
        startButton.isEnabled = capture == nil
        demoButton.isEnabled = capture != nil && !generating
        stopButton.isEnabled = capture != nil
        clearButton.isEnabled = !entries.isEmpty
        focusButton.isEnabled = selectedEntry?.packet.flowKey != nil && flowKey == nil
        resetButton.isEnabled = flowKey != nil
    }

    private func updateSelection() {
        updateControls()
        guard let selection = selectedEntry else {
            displayedNumber = nil
            details.string = "选择一条报文以查看协议字段。"
            bytes.string = "选择一条报文以查看原始字节。"
            return
        }
        guard displayedNumber != selection.number else { return }
        displayedNumber = selection.number
        let packet = selection.packet
        details.string = packet.details
        bytes.string = hexDump(packet.frame.bytes)
        details.scrollToBeginningOfDocument(nil)
        bytes.scrollToBeginningOfDocument(nil)
    }

    private func hexDump(_ data: Data) -> String {
        let values = [UInt8](data)
        return stride(from: 0, to: values.count, by: 16).map { offset in
            let line = values[offset ..< min(offset + 16, values.count)]
            let hex = line.map { String(format: "%02x", $0) }.joined(separator: " ")
            let characters = line.map { byte in
                byte >= 32 && byte < 127 ? Character(UnicodeScalar(byte)) : "·"
            }
            return String(format: "%04x", offset) + "  "
                + hex.padding(toLength: 47, withPad: " ", startingAt: 0)
                + "  " + String(characters)
        }.joined(separator: "\n")
    }

    func numberOfRows(in tableView: NSTableView) -> Int { visible.count }

    func tableViewSelectionDidChange(_ notification: Notification) {
        if !refreshingRows {
            updateSelection()
        }
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard let column = tableColumn, visible.indices.contains(row) else { return nil }
        let entry = visible[row]
        let packet = entry.packet
        let value: String
        switch column.identifier.rawValue {
        case "number": value = String(entry.number)
        case "time": value = clock.string(from: packet.frame.timestamp)
        case "source": value = packet.source
        case "destination": value = packet.destination
        case "protocol": value = packet.protocolName
        case "length": value = String(packet.frame.originalLength)
        default: value = packet.summary
        }

        let identifier = column.identifier
        if let existing = tableView.makeView(withIdentifier: identifier, owner: self) as? NSTableCellView {
            existing.textField?.stringValue = value
            return existing
        }
        let cell = NSTableCellView()
        cell.identifier = identifier
        let field = NSTextField(labelWithString: value)
        field.font = identifier.rawValue == "summary"
            ? .systemFont(ofSize: 12) : .monospacedSystemFont(ofSize: 11, weight: .regular)
        field.lineBreakMode = .byTruncatingTail
        cell.textField = field
        field.translatesAutoresizingMaskIntoConstraints = false
        cell.addSubview(field)
        NSLayoutConstraint.activate([
            field.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 4),
            field.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -4),
            field.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
        ])
        return cell
    }

    func exerciseDemo(in directory: URL, completion: @escaping (Int32) -> Void) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            reportDemoFailure(error.localizedDescription, in: directory, completion: completion)
            return
        }
        after(0.55) {
            do {
                try self.snapshot("01-ready", in: directory)
                self.startCapture()
                guard self.capture != nil else {
                    throw DemoError(self.demoFailure ?? "无法启动 libpcap 抓包。")
                }
                self.generateTraffic()
                self.waitForRealPackets(until: Date().addingTimeInterval(12), in: directory, completion: completion)
            } catch {
                self.reportDemoFailure(error.localizedDescription, in: directory, completion: completion)
            }
        }
    }

    private func waitForRealPackets(until deadline: Date, in folder: URL, completion: @escaping (Int32) -> Void) {
        if let failure = demoFailure {
            reportDemoFailure(failure, in: folder, completion: completion)
        } else if !generating && ProtocolFilter.allCases.allSatisfy({ filter in
            entries.contains { $0.packet.matches(filter) }
        }) {
            recordResults(in: folder, completion: completion)
        } else if Date() >= deadline {
            reportDemoFailure("真实抓包等待超时，未收到全部协议类型的测试报文。", in: folder, completion: completion)
        } else {
            after(0.2) { self.waitForRealPackets(until: deadline, in: folder, completion: completion) }
        }
    }

    private func recordResults(in folder: URL, completion: @escaping (Int32) -> Void) {
        do {
            guard let row = visible.firstIndex(where: { $0.packet.matches(.http) }) else {
                throw DemoError("全量报文视图缺少 HTTP 行。")
            }
            table.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
            table.scrollRowToVisible(row)
            try snapshot("02-capture", in: folder)
            try showDemoFilter(.http)
            try snapshot("03-http", in: folder)
            guard let key = selectedEntry?.packet.flowKey else {
                throw DemoError("选中的 HTTP 报文缺少 TCP 流标识。")
            }
            focusFlow()
            guard !visible.isEmpty, visible.allSatisfy({ $0.packet.flowKey == key }) else {
                throw DemoError("TCP 流追踪结果与选中报文不一致。")
            }
            try snapshot("04-flow", in: folder)
            resetFlow()
            try showDemoFilter(.udp)
            try snapshot("05-udp", in: folder)
            try showDemoFilter(.icmp)
            try snapshot("06-icmp", in: folder)
            try showDemoFilter(.all)
            stopCapture()
            try snapshot("07-stopped", in: folder)
            let totals = ProtocolFilter.allCases.map { filter in
                let matchCount = entries.filter { $0.packet.matches(filter) }.count
                return "\(filter.rawValue) \(matchCount)"
            }.joined(separator: "\n")
            try (totals + "\n").write(to: folder.appendingPathComponent("demo.txt"), atomically: true, encoding: .utf8)
            completion(0)
        } catch {
            reportDemoFailure(error.localizedDescription, in: folder, completion: completion)
        }
    }

    private func showDemoFilter(_ filter: ProtocolFilter) throws {
        guard let index = ProtocolFilter.allCases.firstIndex(of: filter) else {
            throw DemoError("缺少 \(filter.rawValue) 过滤项。")
        }
        filterPicker.selectItem(at: index)
        changeFilter()
        guard !visible.isEmpty, visible.allSatisfy({ $0.packet.matches(filter) }) else {
            throw DemoError("\(filter.rawValue) 视图未显示匹配结果。")
        }
        if selectedEntry == nil {
            table.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
        }
    }

    private func snapshot(_ name: String, in folder: URL) throws {
        guard let view = window?.contentView else { throw DemoError("应用窗口不可用。") }
        view.layoutSubtreeIfNeeded()
        view.displayIfNeeded()
        guard let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) else {
            throw DemoError("无法读取应用窗口画面。")
        }
        view.cacheDisplay(in: view.bounds, to: image)
        guard let data = image.representation(using: .png, properties: [:]) else {
            throw DemoError("无法导出 PNG。")
        }
        try data.write(to: folder.appendingPathComponent(name + ".png"), options: .atomic)
    }

    private func reportDemoFailure(_ reason: String, in folder: URL, completion: (Int32) -> Void) {
        stopCapture()
        FileHandle.standardError.write(Data((reason + "\n").utf8))
        try? (reason + "\n").write(to: folder.appendingPathComponent("demo-error.txt"), atomically: true, encoding: .utf8)
        completion(1)
    }

    private func after(_ seconds: TimeInterval, _ body: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: body)
    }
}

private struct DemoError: LocalizedError {
    let reason: String
    init(_ reason: String) { self.reason = reason }
    var errorDescription: String? { reason }
}

private final class ApplicationDelegate: NSObject, NSApplicationDelegate {
    private var controller: CaptureWindow?
    private let demoDirectory: URL?
    private(set) var result: Int32 = 0

    init(demoDirectory: URL?) {
        self.demoDirectory = demoDirectory
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let window = CaptureWindow()
        controller = window
        window.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
        if let demoDirectory {
            window.exerciseDemo(in: demoDirectory) { [weak self] result in
                self?.result = result
                NSApp.stop(nil)
                if let event = NSEvent.otherEvent(
                    with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0,
                    windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0
                ) {
                    NSApp.postEvent(event, atStart: false)
                }
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        controller?.stopCapture()
    }
}

@discardableResult
func runInterface(demoDirectory: URL? = nil) -> Int32 {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let delegate = ApplicationDelegate(demoDirectory: demoDirectory)
    app.delegate = delegate

    let menu = NSMenu()
    let appItem = NSMenuItem()
    menu.addItem(appItem)
    let appMenu = NSMenu()
    appMenu.addItem(withTitle: "退出回环数据包分析器", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    appItem.submenu = appMenu
    app.mainMenu = menu
    app.run()
    return delegate.result
}
