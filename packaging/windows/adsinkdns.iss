#ifndef MyAppVersion
  #define MyAppVersion "0.3.0"
#endif

#ifndef ReleaseDir
  #define ReleaseDir "..\..\app\build\windows\x64\runner\Release"
#endif

[Setup]
AppId={{8F6C2B54-7D3E-4E91-B5F0-4E3A9A7D6E12}
AppName=AdSinkDNS
AppVersion={#MyAppVersion}
AppVerName=AdSinkDNS {#MyAppVersion}
AppPublisher=gilnett
AppPublisherURL=https://codeberg.org/gilnett/adsinkdns
AppSupportURL=https://github.com/gilnett/adsinkdns/issues
AppUpdatesURL=https://github.com/gilnett/adsinkdns/releases
DefaultDirName={localappdata}\Programs\AdSinkDNS
DefaultGroupName=AdSinkDNS
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist-windows
OutputBaseFilename=AdSinkDNS-v{#MyAppVersion}-windows-x86_64-setup
SetupIconFile=..\..\app\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\adsinkdns_app.exe
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=force
RestartApplications=no
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#ReleaseDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\AdSinkDNS"; Filename: "{app}\adsinkdns_app.exe"
Name: "{autodesktop}\AdSinkDNS"; Filename: "{app}\adsinkdns_app.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\adsinkdns_app.exe"; Description: "{cm:LaunchProgram,AdSinkDNS}"; Flags: nowait postinstall skipifsilent
