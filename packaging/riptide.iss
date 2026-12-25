; Riptide $0 Windows 11 Installer (Inno Setup 6)
; Hardened per independent security-analyst audit:
; - Locked strictly to {autopf}\Riptide (DisableDirPage=yes, UsePreviousAppDir=no)
;   with explicit Admins+SYSTEM full / Users read+exec ACLs to prevent DLL/EXE LPE.
; - Stops running RiptideSvc, WinDivert, tray, and UI cleanly before upgrading or
;   uninstalling, and verifies non-zero exit codes on service registration.
; - Does not auto-launch interactive tray from an elevated installer session; relies
;   on per-user HKCU startup managed cleanly inside Riptide Settings (no HKLM conflict).

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
AppId={{8F6143A4-4C9B-4A89-A09A-6D8E45C29B10}
AppName=Riptide
AppVersion={#AppVersion}
AppPublisher=Riptide Contributors
DefaultDirName={autopf}\Riptide
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName=Riptide
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Riptide-{#AppVersion}-x64-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
SetupIconFile=..\assets\riptide.ico
UninstallDisplayIcon={app}\riptide.ico
MinVersion=10.0.19045
#ifdef UseSignTool
SignedUninstaller=yes
SignTool=riptide_signtool
#endif

[Dirs]
Name: "{app}"; Permissions: admins-full system-full users-readexec

[Files]
Source: "..\target\release\riptide-svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\riptide-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\riptide-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\riptide-ctl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\riptide.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Riptide"; Filename: "{app}\riptide-ui.exe"; IconFilename: "{app}\riptide.ico"
Name: "{commondesktop}\Riptide"; Filename: "{app}\riptide-ui.exe"; IconFilename: "{app}\riptide.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Registry]
; Clean up any legacy HKLM startup entry so Settings -> "Run on Windows startup" (HKCU) is the single source of truth.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "RiptideTray"; Flags: deletevalue uninsdeletevalue

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM riptide-tray.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopRiptideTray"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM riptide-ui.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopRiptideUI"
Filename: "{app}\riptide-svc.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallRiptideService"
Filename: "{sys}\sc.exe"; Parameters: "stop WinDivert"; Flags: runhidden waituntilterminated; RunOnceId: "StopWinDivertDriver"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  // Stop existing service and user helpers cleanly before overwriting files.
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop RiptideSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop SplitVPNSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete SplitVPNSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM riptide-tray.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM riptide-ui.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not Exec(ExpandConstant('{app}\riptide-svc.exe'), '--install', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    begin
      MsgBox('Failed to install or start RiptideSvc (exit code ' + IntToStr(ResultCode) + ').', mbError, MB_OK);
      Abort;
    end;
  end;
end;
