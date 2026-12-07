; Inno Setup script for the IOC Scanner desktop app (Windows, x64).
; Built by packaging/build_windows.py, which passes AppVersion, SourceDir and OutputDir:
;   ISCC /DAppVersion=0.1.0 /DSourceDir=dist\IOC Scanner /DOutputDir=dist\installer ioc-scanner.iss
;
; Installs per user by default (no admin prompt); the first page offers all users instead.
; Uninstalling removes the program only: the database, settings and keyring entries stay, so a
; reinstall keeps them (the README says where they are and how to delete them).

#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist\IOC Scanner"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist\installer"
#endif
#define AppName "IOC Scanner"
#define AppExe "IOC Scanner.exe"

[Setup]
; Never change AppId: Windows uses it to find the installed app for upgrades and uninstall.
AppId={{6F0C8E52-3A47-4B8E-9C1D-5E2A7B4F9D31}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=ioc-scanner contributors
AppPublisherURL=https://github.com/TomKaster/ioc-scanner
AppSupportURL=https://github.com/TomKaster/ioc-scanner/issues
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\..\LICENSE
SetupIconFile=ioc-scanner.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename=ioc-scanner-gui-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Files Python may write next to the program (bytecode caches); user data lives elsewhere.
Type: filesandordirs; Name: "{app}\_internal\__pycache__"
