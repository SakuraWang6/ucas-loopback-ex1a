import AppKit
import Foundation

private final class WorkSurface: NSView {
    private let outlined: Bool

    init(outlined: Bool = false) {
        self.outlined = outlined
        super.init(frame: .zero)
        if outlined {
            wantsLayer = true
            layer?.cornerRadius = 8
            layer?.masksToBounds = true
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("Use init(outlined:)") }

    override func draw(_ dirtyRect: NSRect) {
        if outlined {
            let outline = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.5, dy: 0.5), xRadius: 8, yRadius: 8)
            NSColor.controlBackgroundColor.setFill()
            outline.fill()
            NSColor.separatorColor.setStroke()
            outline.stroke()
        } else {
            NSColor.windowBackgroundColor.setFill()
            dirtyRect.fill()
        }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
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

private final class PacketRowView: NSTableRowView {
    override func drawSelection(in dirtyRect: NSRect) {
        let background = isEmphasized
            ? NSColor.selectedContentBackgroundColor
            : NSColor.unemphasizedSelectedContentBackgroundColor
        background.setFill()
        NSBezierPath(roundedRect: bounds.insetBy(dx: 2, dy: 1), xRadius: 4, yRadius: 4).fill()
    }
}

private final class CaptureWindow: NSWindowController, NSTableViewDataSource, NSTableViewDelegate {
    private struct Entry {
        let number: Int
        let packet: Packet
    }

    private let captureButton = NSButton(title: "开始抓包", target: nil, action: nil)
    private let demoButton = NSButton(title: "生成测试流量", target: nil, action: nil)
    private let clearButton = NSButton(title: "清空", target: nil, action: nil)
    private let flowButton = NSButton(title: "追踪选中 TCP 流", target: nil, action: nil)
    private let filterPicker = NSPopUpButton(frame: .zero, pullsDown: false)
    private let table = NSTableView()
    private let details = NSTextView()
    private let bytes = NSTextView()
    private let statusIcon = NSImageView()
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
    private var filterBeforeFlow: ProtocolFilter?
    private var generating = false
    private var demoFailure: String?
    private var refreshingRows = false
    private var displayedNumber: Int?

    private let logLimit = 1_500
    private let columns: [(id: String, title: String, width: CGFloat)] = [
        ("number", "序号", 54), ("time", "时间", 108),
        ("source", "源端点", 146), ("destination", "目的端点", 146),
        ("protocol", "协议", 76), ("length", "字节", 60),
        ("summary", "摘要", 310)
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
        window.title = "回环数据包分析器"
        window.titleVisibility = .hidden
        window.titlebarSeparatorStyle = .line
        window.contentMinSize = NSSize(width: 920, height: 640)
        window.tabbingMode = .disallowed
        window.center()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm:ss.SSS"
        configureInterface(window)
        setStatus("就绪")
        refreshRows()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("Use init()") }

    private func configureInterface(_ window: NSWindow) {
        let root = WorkSurface()
        window.contentView = root

        configure(captureButton, action: #selector(toggleCapture))
        captureButton.keyEquivalent = "\r"
        captureButton.imagePosition = .imageLeading
        captureButton.widthAnchor.constraint(equalToConstant: 112).isActive = true
        configure(demoButton, action: #selector(generateTraffic))
        configure(clearButton, action: #selector(clearLog))
        configure(flowButton, action: #selector(toggleFlow))
        flowButton.widthAnchor.constraint(equalToConstant: 136).isActive = true
        filterPicker.addItems(withTitles: ProtocolFilter.allCases.map(\.rawValue))
        filterPicker.target = self
        filterPicker.action = #selector(changeFilter)
        filterPicker.setAccessibilityLabel("协议过滤")
        filterPicker.widthAnchor.constraint(equalToConstant: 90).isActive = true

        let title = label("回环数据包分析器", size: 23, weight: .semibold)
        let context = label("lo0   ·   TCP / UDP \(LiveCapture.demoPort)", size: 12, color: .secondaryLabelColor)
        context.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        context.setAccessibilityLabel("回环接口 lo0，演示端口 \(LiveCapture.demoPort)")
        let identity = NSStackView(views: [title, context])
        identity.orientation = .vertical
        identity.alignment = .leading
        identity.spacing = 3
        let symbol = NSImageView()
        symbol.image = NSImage(systemSymbolName: "waveform.path", accessibilityDescription: nil)
        symbol.contentTintColor = .controlAccentColor
        symbol.symbolConfiguration = .init(pointSize: 26, weight: .medium)
        symbol.widthAnchor.constraint(equalToConstant: 32).isActive = true

        let captureBar = NSStackView(views: [symbol, identity, NSView(), demoButton, captureButton])
        captureBar.alignment = .centerY
        captureBar.spacing = 12

        let divider = NSBox()
        divider.boxType = .separator
        divider.heightAnchor.constraint(equalToConstant: 1).isActive = true

        statusIcon.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)
        statusIcon.symbolConfiguration = .init(pointSize: 7, weight: .regular)
        statusIcon.widthAnchor.constraint(equalToConstant: 8).isActive = true
        status.font = .systemFont(ofSize: 12, weight: .medium)
        status.lineBreakMode = .byTruncatingTail
        status.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let connection = NSStackView(views: [statusIcon, status])
        connection.alignment = .centerY
        connection.spacing = 7

        let filterBar = NSStackView(views: [
            connection, NSView(), label("协议", size: 12, color: .secondaryLabelColor),
            filterPicker, flowButton, clearButton
        ])
        filterBar.alignment = .centerY
        filterBar.spacing = 8
        filterBar.setCustomSpacing(14, after: filterPicker)

        count.font = .monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        count.textColor = .secondaryLabelColor
        count.setContentCompressionResistancePriority(.required, for: .horizontal)
        flowLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        flowLabel.textColor = .secondaryLabelColor
        flowLabel.lineBreakMode = .byTruncatingMiddle
        flowLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let packetFooter = NSStackView(views: [count, NSView(), flowLabel])
        packetFooter.alignment = .centerY
        packetFooter.spacing = 12

        let packetTable = makeTable()
        let detailView = makeInspector(title: "报文详情", text: details, wraps: true)
        let hexView = makeInspector(title: "原始字节", text: bytes, wraps: false)
        let inspector = NSStackView(views: [detailView, hexView])
        inspector.orientation = .horizontal
        inspector.distribution = .fill
        inspector.alignment = .top
        inspector.spacing = 12
        NSLayoutConstraint.activate([
            detailView.widthAnchor.constraint(equalTo: hexView.widthAnchor, multiplier: 0.83),
            detailView.heightAnchor.constraint(equalTo: inspector.heightAnchor),
            hexView.heightAnchor.constraint(equalTo: inspector.heightAnchor)
        ])
        for view in [captureBar, divider, filterBar, packetTable, packetFooter, inspector] {
            view.translatesAutoresizingMaskIntoConstraints = false
            root.addSubview(view)
            NSLayoutConstraint.activate([
                view.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
                view.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20)
            ])
        }
        NSLayoutConstraint.activate([
            captureBar.topAnchor.constraint(equalTo: root.topAnchor, constant: 16),
            divider.topAnchor.constraint(equalTo: captureBar.bottomAnchor, constant: 14),
            filterBar.topAnchor.constraint(equalTo: divider.bottomAnchor, constant: 9),
            packetTable.topAnchor.constraint(equalTo: filterBar.bottomAnchor, constant: 8),
            packetTable.heightAnchor.constraint(greaterThanOrEqualToConstant: 212),
            packetFooter.topAnchor.constraint(equalTo: packetTable.bottomAnchor, constant: 8),
            packetFooter.heightAnchor.constraint(equalToConstant: 18),
            inspector.topAnchor.constraint(equalTo: packetFooter.bottomAnchor, constant: 10),
            inspector.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -18),
            inspector.heightAnchor.constraint(equalTo: root.heightAnchor, multiplier: 0.36)
        ])
        window.initialFirstResponder = table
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
        color: NSColor = .labelColor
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

    private func makeTable() -> NSView {
        table.style = .plain
        table.headerView = NSTableHeaderView()
        table.rowHeight = 25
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
            column.minWidth = spec.id == "summary" ? 130 : spec.width
            column.width = spec.width
            table.addTableColumn(column)
        }
        let container = WorkSurface(outlined: true)
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        pin(scroll, in: container, horizontal: 1, vertical: 1)
        emptyLabel.font = .systemFont(ofSize: 14, weight: .medium)
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(emptyLabel)
        NSLayoutConstraint.activate([
            emptyLabel.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: container.centerYAnchor)
        ])
        return container
    }

    private func makeInspector(title: String, text: NSTextView, wraps: Bool) -> NSView {
        let container = WorkSurface(outlined: true)
        let header = label(title, size: 13, weight: .semibold)
        header.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(header)

        let scroll = NSScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = !wraps
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        container.addSubview(scroll)
        text.isEditable = false
        text.isRichText = false
        text.isSelectable = true
        text.isVerticallyResizable = true
        text.isHorizontallyResizable = !wraps
        text.autoresizingMask = wraps ? [.width] : []
        text.textContainer?.widthTracksTextView = wraps
        text.textContainerInset = NSSize(width: 9, height: 6)
        text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        text.textColor = .labelColor
        text.drawsBackground = false
        text.setAccessibilityLabel(title)
        if !wraps {
            // The byte and character columns stay aligned at any window size.
            text.textContainer?.containerSize = NSSize(width: 10_000, height: 10_000)
            text.maxSize = NSSize(width: 10_000, height: 10_000)
            text.minSize = NSSize(width: 512, height: 0)
            text.setFrameSize(NSSize(width: 512, height: 0))
        }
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

    private func setStatus(_ message: String, color: NSColor = .secondaryLabelColor) {
        status.stringValue = message
        status.toolTip = message
        statusIcon.contentTintColor = color
    }

    @objc private func toggleCapture() {
        if capture == nil {
            startCapture()
        } else {
            stopCapture()
        }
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
            setStatus("正在抓包", color: .systemGreen)
            updateControls()
        } catch {
            setStatus("抓包启动失败 · \(error.localizedDescription)", color: .systemRed)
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
        setStatus(message, color: failed ? .systemRed : .secondaryLabelColor)
        updateControls()
    }

    @objc private func generateTraffic() {
        guard capture != nil, !generating else { return }
        demoFailure = nil
        generating = true
        setStatus("正在生成本机测试流量", color: .systemGreen)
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
                    self.setStatus("测试流量失败 · \(failure)", color: .systemRed)
                } else {
                    self.setStatus("正在抓包 · 测试流量已发送", color: .systemGreen)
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
        table.deselectAll(nil)
        resetFlow()
    }

    @objc private func changeFilter() {
        filterBeforeFlow = nil
        refreshRows()
    }

    @objc private func toggleFlow() {
        if flowKey == nil {
            focusFlow()
        } else {
            resetFlow()
        }
    }

    @objc private func focusFlow() {
        guard flowKey == nil, let key = selectedEntry?.packet.flowKey else { return }
        filterBeforeFlow = filter
        flowKey = key
        filterPicker.selectItem(at: 0)
        refreshRows()
    }

    @objc private func resetFlow() {
        flowKey = nil
        if let previousFilter = filterBeforeFlow,
           let index = ProtocolFilter.allCases.firstIndex(of: previousFilter) {
            filterPicker.selectItem(at: index)
        }
        filterBeforeFlow = nil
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
        var totals = visible.count == entries.count
            ? "\(entries.count) 条报文"
            : "显示 \(visible.count) / 保留 \(entries.count)"
        if nextNumber - 1 > entries.count { totals += "  ·  接收 \(nextNumber - 1)" }
        if dropped > 0 { totals += "  ·  队列溢出 \(dropped)" }
        count.stringValue = totals
        flowLabel.stringValue = flowKey.map { "TCP 流 · \($0)" } ?? ""
        updateSelection()
    }

    private func updateControls() {
        let capturing = capture != nil
        captureButton.title = capturing ? "停止" : "开始抓包"
        captureButton.image = NSImage(
            systemSymbolName: capturing ? "stop.fill" : "play.fill",
            accessibilityDescription: nil
        )
        demoButton.isEnabled = capturing && !generating
        clearButton.isEnabled = !entries.isEmpty
        flowButton.title = flowKey == nil ? "追踪选中 TCP 流" : "退出流追踪"
        flowButton.isEnabled = flowKey != nil || selectedEntry?.packet.flowKey != nil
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

    func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
        let identifier = NSUserInterfaceItemIdentifier("packet-row")
        let view = tableView.makeView(withIdentifier: identifier, owner: self) as? PacketRowView
            ?? PacketRowView(frame: .zero)
        view.identifier = identifier
        return view
    }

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
        switch identifier.rawValue {
        case "summary":
            field.font = .systemFont(ofSize: 12)
        case "protocol":
            field.font = .monospacedSystemFont(ofSize: 11, weight: .semibold)
        default:
            field.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        }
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
            guard filter == .http else {
                throw DemoError("退出 TCP 流后丢失了进入前的 HTTP 过滤。")
            }
            focusFlow()
            filterPicker.selectItem(withTitle: ProtocolFilter.tcp.rawValue)
            changeFilter()
            resetFlow()
            guard filter == .tcp else {
                throw DemoError("退出 TCP 流后覆盖了用户重新选择的过滤项。")
            }
            try showDemoFilter(.udp)
            try snapshot("05-udp", in: folder)
            try showDemoFilter(.icmp)
            try snapshot("06-icmp", in: folder)
            try showDemoFilter(.tcp)
            try showDemoFilter(.ipv4)
            try showDemoFilter(.ipv6)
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
        let expected = entries.filter { $0.packet.matches(filter) }.count
        guard expected > 0, visible.count == expected, visible.allSatisfy({ $0.packet.matches(filter) }) else {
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
