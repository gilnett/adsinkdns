import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  var openInBackground: Bool = false

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return !openInBackground
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
