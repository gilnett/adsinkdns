import Cocoa
import FlutterMacOS
import ServiceManagement

class MainFlutterWindow: NSWindow {
  private static let launchAgentLabel = "com.adsinkdns.app"

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    setupNativeChannels(messenger: flutterViewController.engine.binaryMessenger)

    super.awakeFromNib()
  }

  private func setupNativeChannels(messenger: FlutterBinaryMessenger) {
    let startupChannel = FlutterMethodChannel(
      name: "com.adsinkdns.app/startup",
      binaryMessenger: messenger
    )
    startupChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(false)
        return
      }
      switch call.method {
      case "setLaunchAtStartup":
        let args = call.arguments as? [String: Any]
        let enabled = args?["enabled"] as? Bool ?? false
        result(self.setLaunchAtStartup(enabled: enabled))
      case "isLaunchAtStartupEnabled":
        result(self.isLaunchAtStartupEnabled())
      case "getDataDir":
        result(self.resolveApplicationSupportDir())
      default:
        result(FlutterMethodNotImplemented)
      }
    }

    let trayChannel = FlutterMethodChannel(
      name: "com.adsinkdns.app/tray",
      binaryMessenger: messenger
    )
    trayChannel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(false)
        return
      }
      switch call.method {
      case "setOpenInBackground":
        let args = call.arguments as? [String: Any]
        let enabled = args?["enabled"] as? Bool ?? false
        if let delegate = NSApp.delegate as? AppDelegate {
          delegate.openInBackground = enabled
        }
        result(true)
      case "hideToTray":
        self.orderOut(nil)
        result(true)
      case "restoreFromTray":
        self.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        result(true)
      case "setLaunchAtStartup":
        let args = call.arguments as? [String: Any]
        let enabled = args?["enabled"] as? Bool ?? false
        result(self.setLaunchAtStartup(enabled: enabled))
      case "isLaunchAtStartupEnabled":
        result(self.isLaunchAtStartupEnabled())
      case "openExternalUrl":
        let args = call.arguments as? [String: Any]
        let raw = (args?["url"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.hasPrefix("https://"), let url = URL(string: raw) else {
          result(FlutterError(code: "INVALID_URL", message: "Only https:// URLs are allowed", details: nil))
          return
        }
        NSWorkspace.shared.open(url)
        result(true)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  private func resolveApplicationSupportDir() -> String {
    let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
    let appDir = (base ?? URL(fileURLWithPath: NSTemporaryDirectory()))
      .appendingPathComponent("AdSinkDNS", isDirectory: true)
    try? FileManager.default.createDirectory(at: appDir, withIntermediateDirectories: true)
    return appDir.path
  }

  private func launchAgentPlistUrl() -> URL {
    let home = FileManager.default.homeDirectoryForCurrentUser
    return home
      .appendingPathComponent("Library", isDirectory: true)
      .appendingPathComponent("LaunchAgents", isDirectory: true)
      .appendingPathComponent("\(Self.launchAgentLabel).plist", isDirectory: false)
  }

  private func setLaunchAtStartup(enabled: Bool) -> Bool {
    if #available(macOS 13.0, *) {
      do {
        if enabled {
          try SMAppService.mainApp.register()
        } else {
          try SMAppService.mainApp.unregister()
        }
        return true
      } catch {
        // Fall through to LaunchAgent plist fallback for non-sandboxed / dev builds.
      }
    }

    let plistUrl = launchAgentPlistUrl()
    if !enabled {
      try? FileManager.default.removeItem(at: plistUrl)
      return true
    }

    guard let executablePath = Bundle.main.executablePath else {
      return false
    }
    let parentDir = plistUrl.deletingLastPathComponent()
    try? FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
    let plistDict: [String: Any] = [
      "Label": Self.launchAgentLabel,
      "ProgramArguments": [executablePath, "--startup"],
      "RunAtLoad": true,
      "KeepAlive": false,
    ]
    do {
      let data = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
      try data.write(to: plistUrl, options: .atomic)
      return true
    } catch {
      return false
    }
  }

  private func isLaunchAtStartupEnabled() -> Bool {
    if #available(macOS 13.0, *) {
      if SMAppService.mainApp.status == .enabled {
        return true
      }
    }
    return FileManager.default.fileExists(atPath: launchAgentPlistUrl().path)
  }
}
