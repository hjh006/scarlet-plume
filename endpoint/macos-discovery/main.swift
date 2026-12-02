import AppKit
import Foundation

private let files = FileManager.default
private let home = files.homeDirectoryForCurrentUser
private let state = home.appendingPathComponent("Library/Application Support/Scarlet Plume/endpoint-discovery", isDirectory: true)
private let profileFile = state.appendingPathComponent("device.json")
private let localProfile = home.appendingPathComponent("Library/Application Support/Scarlet Plume/endpoint-8890/local-device.json")
private let statusFile = state.appendingPathComponent("last-collection.json")
private let launchDirectory = home.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
private let label = "com.scarletplume.endpoint-discovery"
private let priorLabel = "com.scarletplume.endpoint-ai-discovery-8890"
private let jobFile = launchDirectory.appendingPathComponent(label + ".plist")
private let guiDomain = "gui/\(getuid())"

struct DeviceProfile: Decodable, Equatable {
    let origin: String
    let workspace: String
    let sourceId: Int
    let sourceName: String
    let environment: [String: String]

    static let keys = ["SCARLET_OPERATIONS_TOKEN", "SCARLET_ENDPOINT_KEY_HEX", "SCARLET_ENDPOINT_SCOPE", "SCARLET_ENDPOINT_DEVICE_ID"]

    func validate() throws {
        guard let url = URLComponents(string: origin), let host = url.host, let scheme = url.scheme,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              url.path.isEmpty || url.path == "/",
              scheme == "https" || (scheme == "http" && ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host)),
              workspace.range(of: #"^[A-Za-z0-9_-]{1,80}$"#, options: .regularExpression) != nil,
              sourceId > 0, !sourceName.isEmpty, sourceName.count <= 80,
              Set(environment.keys) == Set(Self.keys),
              let token = environment[Self.keys[0]], !token.isEmpty, token.count <= 1024,
              token.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              let key = environment[Self.keys[1]], key.range(of: #"^[0-9a-fA-F]{64}$"#, options: .regularExpression) != nil,
              let scope = environment[Self.keys[2]], (1...80).contains(scope.utf8.count),
              let device = environment[Self.keys[3]], (1...256).contains(device.utf8.count) else {
            throw CollectorError.message("设备配置格式无效。")
        }
    }
}

enum CollectorError: LocalizedError {
    case message(String)

    var errorDescription: String? {
        switch self { case .message(let text): return text }
    }
}

struct CollectionStatus: Codable {
    let attempt: Date
    let success: Date?
    let sourceId: Int
    let failed: Bool
    let summary: DiscoverySummary?
}

struct DiscoverySummary: Codable {
    struct Skill: Codable {
        let name: String
        let runtime: String
    }

    struct Scan: Codable {
        let runtime: String
        let status: String
    }

    let tools: [String]
    let skills: [Skill]
    let processScan: String
    let skillScans: [Scan]
}

func activeProfile() -> URL? {
    if files.fileExists(atPath: profileFile.path) { return profileFile }
    if files.fileExists(atPath: localProfile.path) { return localProfile }
    return nil
}

func readProfile(_ url: URL) throws -> (DeviceProfile, Data) {
    let attributes = try files.attributesOfItem(atPath: url.path)
    guard attributes[.type] as? FileAttributeType == .typeRegular,
          let size = attributes[.size] as? NSNumber, size.intValue <= 16_384 else {
        throw CollectorError.message("请选择普通的设备配置 JSON 文件。")
    }
    guard let mode = attributes[.posixPermissions] as? NSNumber, mode.intValue & 0o077 == 0,
          let owner = attributes[.ownerAccountID] as? NSNumber, owner.uint32Value == getuid() else {
        throw CollectorError.message("设备配置需要当前用户的私有文件权限。")
    }
    do {
        let data = try Data(contentsOf: url)
        let result = try JSONDecoder().decode(DeviceProfile.self, from: data)
        try result.validate()
        return (result, data)
    } catch {
        throw CollectorError.message("设备配置格式无效，请核对对应设备的配置文件。")
    }
}

func ensureDirectory(_ directory: URL) throws {
    try files.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let attributes = try files.attributesOfItem(atPath: directory.path)
    guard attributes[.type] as? FileAttributeType == .typeDirectory,
          let owner = attributes[.ownerAccountID] as? NSNumber, owner.uint32Value == getuid(),
          directory != state || (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o700 else {
        throw CollectorError.message("本机应用目录权限不符。")
    }
}

func enrollProfile(from url: URL) throws -> URL {
    let (profile, data) = try readProfile(url)
    if let current = activeProfile() {
        guard try readProfile(current).0 == profile else {
            throw CollectorError.message("本机已有不同的设备登记。")
        }
        return current
    }
    try ensureDirectory(state)
    let fd = open(profileFile.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw CollectorError.message("无法新建设备配置。") }
    defer { close(fd) }
    do {
        try FileHandle(fileDescriptor: fd, closeOnDealloc: false).write(contentsOf: data)
    } catch {
        try? files.removeItem(at: profileFile)
        throw CollectorError.message("无法保存设备配置。")
    }
    return profileFile
}

func lastStatus() -> CollectionStatus? {
    guard let attributes = try? files.attributesOfItem(atPath: statusFile.path),
          attributes[.type] as? FileAttributeType == .typeRegular,
          let size = attributes[.size] as? NSNumber, size.intValue <= 65_536,
          let data = try? Data(contentsOf: statusFile) else { return nil }
    return try? JSONDecoder().decode(CollectionStatus.self, from: data)
}

func runCollector(_ url: URL) throws {
    let (profile, _) = try readProfile(url)
    guard let binary = Bundle.main.resourceURL?.appendingPathComponent("scarlet-endpoint-agent"),
          files.isExecutableFile(atPath: binary.path) else {
        throw CollectorError.message("安装包内的采集程序不可用。")
    }
    try ensureDirectory(state)
    let lock = open(state.appendingPathComponent("collection.lock").path, O_WRONLY | O_CREAT | O_NOFOLLOW, 0o600)
    guard lock >= 0 else { throw CollectorError.message("无法准备本机采集。") }
    defer { close(lock) }
    guard flock(lock, LOCK_EX | LOCK_NB) == 0 else {
        throw CollectorError.message("已有一轮采集正在运行。")
    }
    let task = Process()
    task.executableURL = binary
    task.arguments = ["-url", profile.origin, "-ai-discovery", "-ai-discovery-summary", "-ai-discovery-home", home.path]
        + (profile.origin.hasPrefix("http://") ? ["-local"] : [])
    task.environment = ["HOME": home.path].merging(profile.environment) { _, value in value }
    let output = Pipe()
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    try task.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    let failed = task.terminationStatus != 0
    let previous = lastStatus().flatMap { $0.sourceId == profile.sourceId ? $0 : nil }
    let now = Date()
    let summary = failed ? previous?.summary : try? JSONDecoder().decode(DiscoverySummary.self, from: data)
    let result = CollectionStatus(attempt: now, success: failed ? previous?.success : now,
                                  sourceId: profile.sourceId, failed: failed, summary: summary)
    try JSONEncoder().encode(result).write(to: statusFile, options: .atomic)
    guard chmod(statusFile.path, 0o600) == 0 else {
        throw CollectorError.message("本机报送记录权限设置失败。")
    }
    if failed { throw CollectorError.message("上报失败，请核对平台连接与设备配置。") }
}

func launchctl(_ arguments: [String]) -> (Int32, String) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    process.arguments = arguments
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    do {
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: output, as: UTF8.self))
    } catch {
        return (1, "")
    }
}

func hasActiveSchedule(for url: URL) -> Bool {
    launchctl(["print", guiDomain + "/" + label]).0 == 0 ||
        (url == localProfile && launchctl(["print", guiDomain + "/" + priorLabel]).0 == 0)
}

func enableSchedule(for url: URL) throws {
    if hasActiveSchedule(for: url) { return }
    if url == localProfile && files.fileExists(atPath: launchDirectory.appendingPathComponent(priorLabel + ".plist").path) {
        throw CollectorError.message("本机原有登录任务未加载，请恢复原任务。")
    }
    guard let executable = Bundle.main.executableURL else { throw CollectorError.message("应用位置不可用。") }
    let program = [executable.path, "--collect", url.path]
    guard executable.path.hasPrefix(home.appendingPathComponent("Applications").path + "/") ||
          executable.path.hasPrefix("/Applications/") else {
        throw CollectorError.message("请先将应用放到应用程序文件夹，再启用登录采集。")
    }
    try ensureDirectory(launchDirectory)
    let content: [String: Any] = ["Label":label, "ProgramArguments":program, "RunAtLoad":true,
                                  "StartInterval":1800, "LimitLoadToSessionType":"Aqua"]
    let data = try PropertyListSerialization.data(fromPropertyList: content, format: .xml, options: 0)
    let exists = files.fileExists(atPath: jobFile.path)
    if exists {
        guard let prior = try? Data(contentsOf: jobFile), prior == data else {
            throw CollectorError.message("已有另一个安装位置的登录任务，请核对后再启用。")
        }
    } else {
        try data.write(to: jobFile, options: .withoutOverwriting)
    }
    if launchctl(["bootstrap", guiDomain, jobFile.path]).0 != 0 {
        if !exists { try? files.removeItem(at: jobFile) }
        throw CollectorError.message("macOS 暂时无法加载当前用户的登录采集任务。")
    }
}

private let toolLabels = [
    "codex": "Codex", "claude": "Claude", "cursor": "Cursor", "windsurf": "Windsurf",
    "opencode": "OpenCode", "gemini": "Gemini CLI", "openclaw": "OpenClaw",
]

private let runtimeLabels = [
    "agents": "通用 Agent", "claude": "Claude", "codex": "Codex",
    "cursor": "Cursor", "gemini": "Gemini", "opencode": "OpenCode",
]

private struct ConsolePalette {
    let dark: Bool

    init(_ appearance: NSAppearance) {
        dark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
    }

    var paper: NSColor { color(0xeef4fc, 0x0a1423) }
    var surface: NSColor { color(0xfbfdff, 0x101d30) }
    var detail: NSColor { color(0xf3f7fd, 0x142641) }
    var line: NSColor { color(0xcbd9eb, 0x2b415b) }
    var masthead: NSColor { color(0xdeebfa, 0x0b203a) }
    var accent: NSColor { color(0x285dc1, 0x77b7ff) }
    var ink: NSColor { color(0x14223b, 0xe9f2ff) }
    var secondary: NSColor { color(0x3d5378, 0xb4c7e1) }
    var good: NSColor { color(0x0b6558, 0x83e3c6) }
    var warning: NSColor { color(0x89461b, 0xffcb8f) }

    private func color(_ light: UInt32, _ darkValue: UInt32) -> NSColor {
        let value = dark ? darkValue : light
        return NSColor(srgbRed: CGFloat(value >> 16) / 255, green: CGFloat((value >> 8) & 255) / 255,
                       blue: CGFloat(value & 255) / 255, alpha: 1)
    }
}

private final class ConsoleCard: NSView {
    let hero: Bool
    private let art = CALayer()
    private let maskGradient = CAGradientLayer()
    private let heroGradient = CAGradientLayer()
    private let edge = CALayer()
    private lazy var images = ["light", "dark"].map {
        Bundle.main.url(forResource: "hero-" + $0, withExtension: "webp").flatMap { NSImage(contentsOf: $0) }
    }

    init(hero: Bool = false, stack: NSStackView) {
        self.hero = hero
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = 12
        layer?.borderWidth = 1
        layer?.masksToBounds = true
        if hero {
            heroGradient.startPoint = CGPoint(x: 0.1, y: 0.5)
            heroGradient.endPoint = CGPoint(x: 1, y: 0.5)
            layer?.addSublayer(heroGradient)
            maskGradient.colors = [NSColor.clear.cgColor, NSColor.white.cgColor, NSColor.white.cgColor, NSColor.clear.cgColor]
            maskGradient.locations = [0, 0.27, 0.89, 1]
            maskGradient.startPoint = CGPoint(x: 0, y: 0.5)
            maskGradient.endPoint = CGPoint(x: 1, y: 0.5)
            art.mask = maskGradient
            art.contentsGravity = .resizeAspectFill
            layer?.addSublayer(art)
            layer?.addSublayer(edge)
        }
        addSubview(stack)
        stack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: topAnchor), stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor), stack.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
        applyAppearance()
    }

    required init?(coder: NSCoder) { nil }

    override func layout() {
        super.layout()
        guard hero else { return }
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        heroGradient.frame = bounds
        let width = min(bounds.width * 0.42, 305)
        art.frame = CGRect(x: bounds.width - width, y: 0, width: width, height: bounds.height)
        maskGradient.frame = art.bounds
        edge.frame = CGRect(x: 0, y: 0, width: 3, height: bounds.height)
        CATransaction.commit()
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyAppearance()
    }

    private func applyAppearance() {
        let palette = ConsolePalette(effectiveAppearance)
        layer?.backgroundColor = palette.surface.cgColor
        layer?.borderColor = palette.line.cgColor
        if hero {
            heroGradient.colors = [palette.surface.cgColor, palette.surface.cgColor, palette.masthead.cgColor]
            heroGradient.locations = [0, 0.36, 1]
            art.contents = images[palette.dark ? 1 : 0]?.cgImage(forProposedRect: nil, context: nil, hints: nil)
            edge.backgroundColor = palette.accent.cgColor
        }
    }
}

private final class ConsoleCanvas: NSView {
    var appearanceChanged: (() -> Void)?

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        appearanceChanged?()
    }
}

private func makeLabel(_ text: String, size: CGFloat = 13, weight: NSFont.Weight = .regular) -> NSTextField {
    let label = NSTextField(wrappingLabelWithString: text)
    label.font = .systemFont(ofSize: size, weight: weight)
    return label
}

final class CollectorWindow: NSObject, NSApplicationDelegate {
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 650, height: 670),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
    private let canvas = ConsoleCanvas()
    private let stateLabel = makeLabel("", size: 15, weight: .semibold)
    private let scheduleLabel = makeLabel("", size: 12)
    private let timeLabel = makeLabel("", size: 12)
    private let feedback = makeLabel("", size: 12)
    private let categories = NSSegmentedControl(labels: ["AI 工具", "Skills"], trackingMode: .selectOne, target: nil, action: nil)
    private let details = NSTextView.scrollableTextView()
    private var mutedLabels: [NSTextField] = []
    private var headings: [NSTextField] = []
    private var collectButton: NSButton!
    private var busy = false
    private var timer: Timer?
    private var renderedPreview: String?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let content = makeStack(spacing: 11, horizontal: 18, vertical: 16)
        let masthead = makeStack(spacing: 5, horizontal: 19, vertical: 17)
        let title = makeLabel("这台电脑的 AI 采集", size: 24, weight: .semibold)
        let purpose = makeLabel("公司安全团队通过此应用盘点正在运行的已知 AI 工具和已安装的 Skills。", size: 12)
        for label in [title, purpose] {
            masthead.addArrangedSubview(label)
            label.widthAnchor.constraint(equalTo: masthead.widthAnchor, multiplier: 0.57, constant: -8).isActive = true
        }
        headings.append(title)
        mutedLabels.append(purpose)
        add(ConsoleCard(hero: true, stack: masthead), to: content)

        let status = makeStack(spacing: 4, horizontal: 16, vertical: 11)
        for label in [stateLabel, scheduleLabel, timeLabel] { add(label, to: status) }
        mutedLabels += [scheduleLabel, timeLabel]
        add(ConsoleCard(stack: status), to: content)

        let report = makeStack(spacing: 9, horizontal: 16, vertical: 12)
        let reportHeading = makeLabel("最近一次成功报送的明细", size: 14, weight: .semibold)
        headings.append(reportHeading)
        add(reportHeading, to: report)
        categories.selectedSegment = 0
        categories.setAccessibilityLabel("报送明细类别")
        categories.target = self
        categories.action = #selector(categoryChanged)
        report.addArrangedSubview(categories)
        if let snapshot = details.documentView as? NSTextView {
            snapshot.isEditable = false
            snapshot.isSelectable = true
            snapshot.textContainerInset = NSSize(width: 10, height: 8)
            snapshot.setAccessibilityLabel("最近一次成功报送的明细")
        }
        details.borderType = .noBorder
        details.autohidesScrollers = true
        details.wantsLayer = true
        details.layer?.cornerRadius = 8
        details.layer?.borderWidth = 1
        details.layer?.masksToBounds = true
        details.heightAnchor.constraint(greaterThanOrEqualToConstant: 144).isActive = true
        details.setContentHuggingPriority(.defaultLow, for: .vertical)
        details.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
        add(details, to: report)
        let reportCard = ConsoleCard(stack: report)
        reportCard.setContentHuggingPriority(.defaultLow, for: .vertical)
        add(reportCard, to: content)

        let privacy = makeStack(spacing: 6, horizontal: 16, vertical: 12)
        let privacyHeading = makeLabel("报送范围", size: 14, weight: .semibold)
        headings.append(privacyHeading)
        add(privacyHeading, to: privacy)
        for text in [
            "报送工具名称、Skills 名称和所属工具，以及检查时间、系统类型、扫描状态和用来关联本机的代号。",
            "此应用不会读取聊天、提示词、文件正文或浏览记录，也不会上报账号名、文件路径或进程参数。",
            "对采集范围或结果有疑问，请联系公司 IT。",
        ] {
            let label = makeLabel(text, size: 12)
            mutedLabels.append(label)
            add(label, to: privacy)
        }
        add(ConsoleCard(stack: privacy), to: content)

        collectButton = NSButton(title: "立即检查并报送", target: self, action: #selector(collectPressed))
        collectButton.bezelStyle = .rounded
        collectButton.controlSize = .large
        collectButton.bezelColor = NSColor(srgbRed: 0.12, green: 0.32, blue: 0.78, alpha: 1)
        let actions = NSStackView(views: [collectButton, feedback])
        actions.orientation = .horizontal
        actions.alignment = .centerY
        actions.spacing = 10
        collectButton.setContentHuggingPriority(.required, for: .horizontal)
        collectButton.setContentCompressionResistancePriority(.required, for: .horizontal)
        mutedLabels.append(feedback)
        add(actions, to: content)

        canvas.wantsLayer = true
        canvas.addSubview(content)
        content.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            content.topAnchor.constraint(equalTo: canvas.topAnchor),
            content.leadingAnchor.constraint(equalTo: canvas.leadingAnchor),
            content.trailingAnchor.constraint(equalTo: canvas.trailingAnchor),
            content.bottomAnchor.constraint(equalTo: canvas.bottomAnchor),
        ])
        window.title = "赤翎端侧采集"
        window.contentMinSize = NSSize(width: 570, height: 640)
        window.contentView = canvas
        canvas.appearanceChanged = { [weak self] in
            self?.renderedPreview = nil
            self?.refresh()
        }
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in self?.refresh() }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func makeStack(spacing: CGFloat, horizontal: CGFloat, vertical: CGFloat) -> NSStackView {
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = spacing
        stack.edgeInsets = NSEdgeInsets(top: vertical, left: horizontal, bottom: vertical, right: horizontal)
        return stack
    }

    private func add(_ view: NSView, to stack: NSStackView) {
        stack.addArrangedSubview(view)
        view.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -stack.edgeInsets.left - stack.edgeInsets.right).isActive = true
    }

    private func time(_ date: Date) -> String {
        DateFormatter.localizedString(from: date, dateStyle: .medium, timeStyle: .medium)
    }

    private func displaySummary(_ status: CollectionStatus?, palette: ConsolePalette) {
        guard let view = details.documentView as? NSTextView else { return }
        var sections = [(heading: "", body: "等待本机完成首次报送。")]
        categories.isEnabled = status?.summary != nil
        if let summary = status?.summary {
            if categories.selectedSegment == 0 {
                let tools = summary.tools.map { toolLabels[$0] ?? $0 }.joined(separator: "\n")
                let complete = summary.processScan == "complete"
                let emptyText = complete ? "未识别到正在运行的受支持 AI 工具。" : "没有可显示的工具名称。"
                sections = [(heading: "运行中的 AI 工具 · \(summary.tools.count) 项", body: tools.isEmpty ? emptyText : tools)]
                if !complete { sections.append((heading: "检查范围", body: "运行中工具的检查范围不完整。")) }
            } else {
                let byRuntime = Dictionary(grouping: summary.skills, by: \.runtime)
                let incomplete = summary.skillScans.filter { $0.status != "complete" }
                sections = byRuntime.keys.sorted().compactMap { runtime in
                    guard let skills = byRuntime[runtime] else { return nil }
                    return ((runtimeLabels[runtime] ?? runtime) + " · \(skills.count) 项",
                            skills.map(\.name).joined(separator: "\n"))
                }
                if sections.isEmpty {
                    sections = [("", incomplete.isEmpty ? "在检查范围内未发现 Skills。" : "没有可显示的 Skills 名称。")]
                }
                if !incomplete.isEmpty {
                    sections.append((heading: "检查范围", body: incomplete.map {
                        (runtimeLabels[$0.runtime] ?? $0.runtime) + ($0.status == "partial" ? "：仅完成部分检查" : "：未能检查")
                    }.joined(separator: "\n")))
                }
            }
        } else if status?.success != nil {
            sections = [(heading: "", body: "这条报送记录暂无本机明细。下一次成功报送后会在此显示。")]
        }
        let text = sections.map { $0.heading + "\n" + $0.body }.joined(separator: "\n\n")
        guard renderedPreview != text else { return }
        renderedPreview = text
        let content = NSMutableAttributedString()
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineSpacing = 3
        for (index, section) in sections.enumerated() {
            if !section.heading.isEmpty {
                content.append(NSAttributedString(string: section.heading + "\n", attributes: [
                    .font: NSFont.systemFont(ofSize: 12, weight: .semibold),
                    .foregroundColor: palette.accent, .paragraphStyle: paragraph,
                ]))
            }
            let separator = index == sections.count - 1 ? "" : "\n\n"
            content.append(NSAttributedString(string: section.body + separator, attributes: [
                .font: NSFont.systemFont(ofSize: 12), .foregroundColor: palette.ink, .paragraphStyle: paragraph,
            ]))
        }
        view.textStorage?.setAttributedString(content)
        view.scrollToBeginningOfDocument(nil)
    }

    private func refresh() {
        let url = activeProfile()
        let profile = url.flatMap { try? readProfile($0).0 }
        let active = profile != nil && url.map(hasActiveSchedule) == true
        let status = lastStatus().flatMap { $0.sourceId == profile?.sourceId ? $0 : nil }
        let palette = ConsolePalette(canvas.effectiveAppearance)
        canvas.layer?.backgroundColor = palette.paper.cgColor
        window.backgroundColor = palette.paper
        headings.forEach { $0.textColor = palette.ink }
        mutedLabels.forEach { $0.textColor = palette.secondary }
        details.backgroundColor = palette.detail
        (details.documentView as? NSTextView)?.backgroundColor = palette.detail
        details.layer?.borderColor = palette.line.cgColor
        stateLabel.stringValue = if busy { "正在检查并报送" }
            else if profile == nil { "这台电脑尚未完成启用" }
            else if status?.failed == true { "上一次报送未成功" }
            else if status?.success != nil { "最近一次报送成功" }
            else { "等待本机报送结果" }
        stateLabel.textColor = if busy { palette.accent }
            else if status?.failed == true { palette.warning }
            else if status?.success != nil { palette.good }
            else { palette.ink }
        scheduleLabel.stringValue = if active { "定时检查已启用 · 登录时及每 30 分钟" }
            else if profile == nil { "如需启用，请联系公司 IT。" }
            else { "定时检查尚未启用" }
        var times: [String] = []
        if let last = status?.success { times.append("上次成功  " + time(last)) }
        if let status, status.failed { times.append("最近失败  " + time(status.attempt)) }
        timeLabel.stringValue = times.isEmpty ? "本机暂无成功报送时间" : times.joined(separator: "    ")
        collectButton.isEnabled = !busy && profile != nil
        displaySummary(status, palette: palette)
    }

    @objc private func categoryChanged() { refresh() }

    @objc private func collectPressed() {
        guard !busy, let url = activeProfile() else { return }
        busy = true
        feedback.stringValue = ""
        refresh()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let message: String
            do { try runCollector(url); message = "报送已完成。" }
            catch { message = "本次检查未能完成。可稍后重试，或联系公司 IT。" }
            DispatchQueue.main.async {
                self?.busy = false
                self?.feedback.stringValue = message
                self?.refresh()
            }
        }
    }
}

if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--collect" {
    do { try runCollector(URL(fileURLWithPath: CommandLine.arguments[2])); exit(0) }
    catch { exit(1) }
}
if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--enroll" {
    do {
        guard getuid() != 0 else { throw CollectorError.message("请在设备用户的登录会话内登记。") }
        try enableSchedule(for: enrollProfile(from: URL(fileURLWithPath: CommandLine.arguments[2])))
        print("设备登记已完成。")
        exit(0)
    } catch {
        FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
        exit(1)
    }
}
if CommandLine.arguments.dropFirst() == ["--status"] {
    guard let url = activeProfile(), let profile = try? readProfile(url).0 else { exit(2) }
    print("source=\(profile.sourceId) schedule=\(hasActiveSchedule(for: url) ? "active" : "inactive")")
    exit(0)
}

let app = NSApplication.shared
let controller = CollectorWindow()
app.delegate = controller
app.setActivationPolicy(.regular)
app.run()
