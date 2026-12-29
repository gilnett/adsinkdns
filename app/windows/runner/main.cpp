#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "flutter_window.h"
#include "utils.h"

namespace {

std::wstring Utf8ToWide(const std::string& utf8) {
  if (utf8.empty()) return L"";
  int len = ::MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, nullptr, 0);
  if (len <= 1) return L"";
  std::wstring wide(static_cast<size_t>(len - 1), L'\0');
  ::MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, &wide[0], len);
  return wide;
}

bool IsReparsePointOrSymlink(const std::filesystem::path& p) {
  std::error_code ec;
  if (std::filesystem::is_symlink(p, ec)) {
    return true;
  }
  DWORD attrs = ::GetFileAttributesW(p.c_str());
  if (attrs != INVALID_FILE_ATTRIBUTES &&
      (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return true;
  }
  return false;
}

std::wstring StripTrailingSeparators(std::wstring s) {
  while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) {
    s.pop_back();
  }
  return s;
}

bool HasReparsePointInAncestors(const std::filesystem::path& target) {
  namespace fs = std::filesystem;
  if (target.empty()) {
    return true;
  }
  fs::path cur;
  for (const auto& part : target) {
    cur /= part;
    if (cur == target.root_name() || cur == target.root_path()) {
      continue;
    }
    if (IsReparsePointOrSymlink(cur)) {
      return true;
    }
  }
  return false;
}

bool IsPathConfinedWithoutSymlinks(const std::filesystem::path& root,
                                   const std::filesystem::path& canon_root,
                                   const std::filesystem::path& rel) {
  namespace fs = std::filesystem;
  if (rel.empty() || rel.is_absolute()) {
    return false;
  }
  fs::path cur = root;
  if (IsReparsePointOrSymlink(cur)) {
    return false;
  }
  for (const auto& part : rel) {
    if (part.empty() || part == L"." || part == L"..") {
      return false;
    }
    cur /= part;
    if (IsReparsePointOrSymlink(cur)) {
      return false;
    }
  }
  std::error_code ec;
  fs::path canon_parent = fs::weakly_canonical(cur.parent_path(), ec);
  if (ec) {
    return false;
  }
  auto root_it = canon_root.begin();
  auto parent_it = canon_parent.begin();
  for (; root_it != canon_root.end(); ++root_it, ++parent_it) {
    if (parent_it == canon_parent.end() || *root_it != *parent_it) {
      return false;
    }
  }
  return true;
}

bool ReadOpenInBackgroundFromConfig() {
  wchar_t local_app_data[MAX_PATH]{};
  DWORD env_len =
      ::GetEnvironmentVariableW(L"LOCALAPPDATA", local_app_data, MAX_PATH);
  if (env_len == 0 || env_len >= MAX_PATH) {
    return false;
  }
  std::filesystem::path cfg_path = std::filesystem::path(local_app_data) /
                                   L"AdSinkDNS" / L"adsinkdns_runtime" /
                                   L"v02_config.json";
  std::ifstream ifs(cfg_path);
  if (!ifs.is_open()) {
    return false;
  }
  std::string content((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
  const std::string key = "\"open_in_background\"";
  size_t pos = content.find(key);
  if (pos == std::string::npos) {
    return false;
  }
  pos += key.size();
  while (pos < content.size() &&
         (content[pos] == ' ' || content[pos] == '\t' || content[pos] == '\r' ||
          content[pos] == '\n' || content[pos] == ':')) {
    ++pos;
  }
  return content.compare(pos, 4, "true") == 0;
}

int RunInstallUpdateHandoff(const std::wstring& target_dir_str) {
  namespace fs = std::filesystem;
  wchar_t self_path_buf[MAX_PATH]{};
  DWORD self_len = ::GetModuleFileNameW(nullptr, self_path_buf, MAX_PATH);
  if (self_len == 0 || self_len >= MAX_PATH) {
    return EXIT_FAILURE;
  }
  fs::path self_path(self_path_buf);
  fs::path source_dir = self_path.parent_path();
  fs::path target_dir(StripTrailingSeparators(target_dir_str));

  // Ask any running AdSinkDNS instance to quit cleanly (including tray mode),
  // remembering whether it was hidden in the systray or visible in foreground.
  const UINT quit_msg = ::RegisterWindowMessageW(L"AdSinkDNS_QuitForUpdate");
  bool checked_visibility = false;
  bool was_hidden = false;
  for (int attempt = 0; attempt < 3; ++attempt) {
    HWND existing =
        ::FindWindowW(L"FLUTTER_RUNNER_WIN32_WINDOW", L"AdSinkDNS");
    if (existing == nullptr) {
      break;
    }
    if (!checked_visibility) {
      was_hidden = !::IsWindowVisible(existing);
      checked_visibility = true;
    }
    DWORD pid = 0;
    ::GetWindowThreadProcessId(existing, &pid);
    if (pid == 0 || pid == ::GetCurrentProcessId()) {
      break;
    }
    HANDLE proc = ::OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, pid);
    if (quit_msg != 0) {
      ::PostMessageW(existing, quit_msg, 0, 0);
    }
    ::PostMessageW(existing, WM_CLOSE, 0, 0);
    if (proc != nullptr) {
      DWORD wait_res = ::WaitForSingleObject(proc, 4000);
      if (wait_res != WAIT_OBJECT_0) {
        ::TerminateProcess(proc, 0);
        ::WaitForSingleObject(proc, 2000);
      }
      ::CloseHandle(proc);
    } else {
      ::Sleep(500);
    }
  }

  if (!checked_visibility) {
    was_hidden = ReadOpenInBackgroundFromConfig();
  }

  // Wait briefly for OS file locks on adsinkdns_app.exe / adsinkdns_bridge.dll.
  ::Sleep(300);

  std::error_code ec;
  if (target_dir.empty() || HasReparsePointInAncestors(target_dir)) {
    return EXIT_FAILURE;
  }
  fs::create_directories(target_dir, ec);
  if (ec || HasReparsePointInAncestors(target_dir)) {
    return EXIT_FAILURE;
  }
  fs::path canon_src = fs::weakly_canonical(source_dir, ec);
  fs::path canon_dst = fs::weakly_canonical(target_dir, ec);
  if (ec || canon_src == canon_dst) {
    return EXIT_FAILURE;
  }
  // Prevent infinite self-copy when target_dir is nested inside source_dir.
  const std::wstring src_prefix = canon_src.wstring() + L"\\";
  if (canon_dst.wstring().rfind(src_prefix, 0) == 0) {
    return EXIT_FAILURE;
  }

  bool copied_ok = false;
  for (int retry = 0; retry < 5; ++retry) {
    ec.clear();
    bool pass_ok = true;
    for (const auto& entry : fs::recursive_directory_iterator(
             source_dir, fs::directory_options::skip_permission_denied, ec)) {
      if (ec) {
        pass_ok = false;
        break;
      }
      if (entry.is_symlink(ec)) {
        continue;
      }
      fs::path rel = fs::relative(entry.path(), source_dir, ec);
      if (ec) {
        pass_ok = false;
        break;
      }
      fs::path dst = target_dir / rel;
      if (!IsPathConfinedWithoutSymlinks(target_dir, canon_dst, rel) ||
          fs::is_symlink(dst, ec) || ec) {
        return EXIT_FAILURE;
      }
      if (entry.is_directory(ec)) {
        fs::create_directories(dst, ec);
      } else if (entry.is_regular_file(ec)) {
        fs::create_directories(dst.parent_path(), ec);
        if (IsReparsePointOrSymlink(dst.parent_path()) ||
            fs::is_symlink(dst, ec) || ec) {
          return EXIT_FAILURE;
        }
        fs::copy_file(entry.path(), dst, fs::copy_options::overwrite_existing,
                      ec);
      }
      if (ec) {
        pass_ok = false;
        break;
      }
    }
    if (pass_ok && !ec) {
      copied_ok = true;
      break;
    }
    ::Sleep(400);
  }
  if (!copied_ok) {
    return EXIT_FAILURE;
  }

  // Relaunch the newly installed executable preserving its prior window state,
  // breaking away from any parent installer/terminal Job Object.
  fs::path installed_exe = target_dir / self_path.filename();
  std::wstring cmd = L"\"" + installed_exe.wstring() + L"\"";
  if (was_hidden) {
    cmd += L" --startup";
  }
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  DWORD create_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
                       CREATE_BREAKAWAY_FROM_JOB;
  BOOL launched =
      ::CreateProcessW(installed_exe.c_str(), &cmd[0], nullptr, nullptr, FALSE,
                       create_flags, nullptr, target_dir.c_str(), &si, &pi);
  if (!launched) {
    launched = ::CreateProcessW(
        installed_exe.c_str(), &cmd[0], nullptr, nullptr, FALSE,
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, nullptr,
        target_dir.c_str(), &si, &pi);
  }
  if (launched) {
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return EXIT_SUCCESS;
  }
  return EXIT_FAILURE;
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  // Built-in self-update handoff: --install-update <target_dir>
  for (size_t i = 0; i < command_line_arguments.size(); ++i) {
    const std::string& arg = command_line_arguments[i];
    if (arg == "--install-update" && i + 1 < command_line_arguments.size()) {
      return RunInstallUpdateHandoff(Utf8ToWide(command_line_arguments[i + 1]));
    }
    const std::string prefix = "--install-update=";
    if (arg.rfind(prefix, 0) == 0 && arg.size() > prefix.size()) {
      return RunInstallUpdateHandoff(Utf8ToWide(arg.substr(prefix.size())));
    }
  }

  // Enforce a single desktop instance; bring the existing window to front.
  HANDLE single_instance_mutex = ::CreateMutexW(
      nullptr, TRUE, L"Local\\AdSinkDNS_SingleInstance_Mutex");
  if (single_instance_mutex != nullptr &&
      ::GetLastError() == ERROR_ALREADY_EXISTS) {
    HWND existing =
        ::FindWindowW(L"FLUTTER_RUNNER_WIN32_WINDOW", L"AdSinkDNS");
    if (existing != nullptr) {
      ::ShowWindow(existing, SW_RESTORE);
      ::SetForegroundWindow(existing);
    }
    ::CloseHandle(single_instance_mutex);
    return EXIT_SUCCESS;
  }

  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  bool started_at_boot = false;
  for (const auto& arg : command_line_arguments) {
    if (arg == "--startup") {
      started_at_boot = true;
      break;
    }
  }

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project, started_at_boot);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"AdSinkDNS", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  if (single_instance_mutex != nullptr) {
    ::ReleaseMutex(single_instance_mutex);
    ::CloseHandle(single_instance_mutex);
  }
  return EXIT_SUCCESS;
}
