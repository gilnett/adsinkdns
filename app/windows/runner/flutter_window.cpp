#include "flutter_window.h"

#include <optional>

#include "flutter/generated_plugin_registrant.h"
#include "resource.h"

namespace {
constexpr UINT kTrayCallbackMsg = WM_APP + 1;
constexpr UINT kTrayIconId = 1;
constexpr UINT_PTR kTrayCmdOpen = 1001;
constexpr UINT_PTR kTrayCmdExit = 1002;
const UINT kQuitForUpdateMsg =
    ::RegisterWindowMessageW(L"AdSinkDNS_QuitForUpdate");
constexpr wchar_t kRunRegistrySubkey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunRegistryValueName[] = L"AdSinkDNS";
}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project,
                             bool started_at_boot)
    : project_(project), started_at_boot_(started_at_boot) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetupTrayChannel();
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    if (started_at_boot_) {
      EnsureTrayIcon();
    } else {
      this->Show();
    }
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::SetupTrayChannel() {
  tray_channel_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      flutter_controller_->engine()->messenger(),
      "com.adsinkdns.app/tray",
      &flutter::StandardMethodCodec::GetInstance());

  tray_channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
        const std::string& method = call.method_name();
        if (method == "setOpenInBackground") {
          bool enabled = false;
          if (const auto* args = std::get_if<flutter::EncodableMap>(call.arguments())) {
            auto it = args->find(flutter::EncodableValue("enabled"));
            if (it != args->end()) {
              if (const auto* val = std::get_if<bool>(&it->second)) {
                enabled = *val;
              }
            }
          }
          open_in_background_ = enabled;
          if (enabled) {
            EnsureTrayIcon();
          } else {
            RemoveTrayIcon();
          }
          result->Success(flutter::EncodableValue(true));
        } else if (method == "hideToTray") {
          EnsureTrayIcon();
          ShowWindow(GetHandle(), SW_HIDE);
          result->Success(flutter::EncodableValue(true));
        } else if (method == "restoreFromTray") {
          RestoreFromTray();
          result->Success(flutter::EncodableValue(true));
        } else if (method == "setLaunchAtStartup") {
          bool enabled = false;
          if (const auto* args = std::get_if<flutter::EncodableMap>(call.arguments())) {
            auto it = args->find(flutter::EncodableValue("enabled"));
            if (it != args->end()) {
              if (const auto* val = std::get_if<bool>(&it->second)) {
                enabled = *val;
              }
            }
          }
          bool ok = SetLaunchAtStartup(enabled);
          result->Success(flutter::EncodableValue(ok));
        } else if (method == "isLaunchAtStartupEnabled") {
          result->Success(flutter::EncodableValue(IsLaunchAtStartupEnabled()));
        } else if (method == "openExternalUrl") {
          std::string url;
          if (const auto* args = std::get_if<flutter::EncodableMap>(call.arguments())) {
            auto it = args->find(flutter::EncodableValue("url"));
            if (it != args->end()) {
              if (const auto* val = std::get_if<std::string>(&it->second)) {
                url = *val;
              }
            }
          }
          if (url.rfind("https://", 0) != 0) {
            result->Error("INVALID_URL", "Only https:// URLs are allowed");
            return;
          }
          int len = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, nullptr, 0);
          std::wstring wide_url(len > 0 ? len - 1 : 0, L'\0');
          if (len > 1) {
            MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, &wide_url[0], len);
          }
          ShellExecuteW(nullptr, L"open", wide_url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
          result->Success(flutter::EncodableValue(true));
        } else {
          result->NotImplemented();
        }
      });
}

void FlutterWindow::EnsureTrayIcon() {
  if (tray_added_ || !GetHandle()) {
    return;
  }
  ZeroMemory(&tray_data_, sizeof(tray_data_));
  tray_data_.cbSize = sizeof(NOTIFYICONDATAW);
  tray_data_.hWnd = GetHandle();
  tray_data_.uID = kTrayIconId;
  tray_data_.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  tray_data_.uCallbackMessage = kTrayCallbackMsg;
  tray_data_.hIcon = LoadIcon(GetModuleHandle(nullptr), MAKEINTRESOURCE(IDI_APP_ICON));
  wcscpy_s(tray_data_.szTip, L"AdSinkDNS - Local DNS Shield");
  if (Shell_NotifyIconW(NIM_ADD, &tray_data_)) {
    tray_added_ = true;
  }
}

void FlutterWindow::RemoveTrayIcon() {
  if (!tray_added_) {
    return;
  }
  Shell_NotifyIconW(NIM_DELETE, &tray_data_);
  tray_added_ = false;
}

void FlutterWindow::RestoreFromTray() {
  HWND hwnd = GetHandle();
  if (!hwnd) {
    return;
  }
  ShowWindow(hwnd, SW_RESTORE);
  ShowWindow(hwnd, SW_SHOW);
  SetForegroundWindow(hwnd);
}

void FlutterWindow::ShowTrayMenu(HWND hwnd) {
  POINT pt{};
  GetCursorPos(&pt);
  HMENU menu = CreatePopupMenu();
  if (!menu) {
    return;
  }
  AppendMenuW(menu, MF_STRING, kTrayCmdOpen, L"Open AdSinkDNS");
  AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
  AppendMenuW(menu, MF_STRING, kTrayCmdExit, L"Exit AdSinkDNS");
  SetForegroundWindow(hwnd);
  TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, nullptr);
  DestroyMenu(menu);
}

bool FlutterWindow::SetLaunchAtStartup(bool enabled) {
  HKEY key = nullptr;
  LONG open_res = RegCreateKeyExW(
      HKEY_CURRENT_USER, kRunRegistrySubkey, 0, nullptr, 0,
      KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &key, nullptr);
  if (open_res != ERROR_SUCCESS || !key) {
    return false;
  }

  bool ok = false;
  if (enabled) {
    wchar_t exe_path[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, exe_path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
      std::wstring value = L"\"";
      value.append(exe_path, len);
      value.append(L"\" --startup");
      DWORD byte_len = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
      ok = (RegSetValueExW(key, kRunRegistryValueName, 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(value.c_str()),
                           byte_len) == ERROR_SUCCESS);
    }
  } else {
    LONG del_res = RegDeleteValueW(key, kRunRegistryValueName);
    ok = (del_res == ERROR_SUCCESS || del_res == ERROR_FILE_NOT_FOUND);
  }
  RegCloseKey(key);
  return ok;
}

bool FlutterWindow::IsLaunchAtStartupEnabled() const {
  HKEY key = nullptr;
  LONG open_res = RegOpenKeyExW(HKEY_CURRENT_USER, kRunRegistrySubkey, 0,
                                KEY_QUERY_VALUE, &key);
  if (open_res != ERROR_SUCCESS || !key) {
    return false;
  }
  DWORD type = 0;
  DWORD size = 0;
  LONG query_res =
      RegQueryValueExW(key, kRunRegistryValueName, nullptr, &type, nullptr, &size);
  RegCloseKey(key);
  return (query_res == ERROR_SUCCESS && type == REG_SZ && size > sizeof(wchar_t));
}

void FlutterWindow::OnDestroy() {
  RemoveTrayIcon();
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  if (kQuitForUpdateMsg != 0 && message == kQuitForUpdateMsg) {
    force_quit_ = true;
    RemoveTrayIcon();
    DestroyWindow(hwnd);
    return 0;
  }

  switch (message) {
    case WM_FONTCHANGE:
      if (flutter_controller_ && flutter_controller_->engine()) {
        flutter_controller_->engine()->ReloadSystemFonts();
      }
      break;
    case WM_QUERYENDSESSION:
      return TRUE;
    case WM_ENDSESSION:
      if (wparam) {
        force_quit_ = true;
        RemoveTrayIcon();
      }
      return 0;
    case WM_CLOSE:
      if (open_in_background_ && !force_quit_) {
        EnsureTrayIcon();
        ShowWindow(hwnd, SW_HIDE);
        return 0;
      }
      break;
    case kTrayCallbackMsg:
      if (lparam == WM_LBUTTONDBLCLK || lparam == WM_LBUTTONUP) {
        RestoreFromTray();
      } else if (lparam == WM_RBUTTONUP) {
        ShowTrayMenu(hwnd);
      }
      return 0;
    case WM_COMMAND:
      if (LOWORD(wparam) == kTrayCmdOpen) {
        RestoreFromTray();
        return 0;
      } else if (LOWORD(wparam) == kTrayCmdExit) {
        force_quit_ = true;
        RemoveTrayIcon();
        DestroyWindow(hwnd);
        return 0;
      }
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
