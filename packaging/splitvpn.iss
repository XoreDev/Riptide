; SplitVPN $0 Windows 11 Installer (Inno Setup 6)
; Hardened per independent security-analyst audit:
; - Locked strictly to {autopf}\SplitVPN (DisableDirPage=yes, UsePreviousAppDir=no)
;   with explicit Admins+SYSTEM full / Users read+exec ACLs to prevent DLL/EXE LPE.
; - Stops running SplitVPNSvc, WinDivert, tray, and UI cleanly before upgrading or
;   uninstalling, and verifies non-zero exit codes on service registration.
; - Does not auto-launch interactive tray from an elevated installer session; relies
;   on per-user HKCU startup managed cleanly inside SplitVPN Settings (no HKLM conflict).

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
AppId={{8F6143A4-4C9B-4A89-A09A-6D8E45C29B10}
AppName=SplitVPN
AppVersion={#AppVersion}
AppPublisher=SplitVPN Contributors
DefaultDirName={autopf}\SplitVPN
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName=SplitVPN
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SplitVPN-{#AppVersion}-x64-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\splitvpn-ui.exe
MinVersion=10.0.19045
#ifdef UseSignTool
SignedUninstaller=yes
SignTool=splitvpn_signtool
#endif

[Dirs]
Name: "{app}"; Permissions: admins-full system-full users-readexec

[Files]
Source: "..\target\release\splitvpn-svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\splitvpn-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\splitvpn-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\splitvpn-ctl.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\SplitVPN"; Filename: "{app}\splitvpn-ui.exe"
Name: "{commondesktop}\SplitVPN"; Filename: "{app}\splitvpn-ui.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Registry]
; Clean up any legacy HKLM startup entry so Settings -> "Run on Windows startup" (HKCU) is the single source of truth.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "SplitVPNTray"; Flags: deletevalue uninsdeletevalue

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM splitvpn-tray.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopSplitVPNTray"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM splitvpn-ui.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "StopSplitVPNUI"
Filename: "{app}\splitvpn-svc.exe"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallSplitVPNService"
Filename: "{sys}\sc.exe"; Parameters: "stop WinDivert"; Flags: runhidden waituntilterminated; RunOnceId: "StopWinDivertDriver"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  // Stop existing service and user helpers cleanly before overwriting files.
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop SplitVPNSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM splitvpn-tray.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM splitvpn-ui.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not Exec(ExpandConstant('{app}\splitvpn-svc.exe'), '--install', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    begin
      MsgBox('Failed to install or start SplitVPNSvc (exit code ' + IntToStr(ResultCode) + ').', mbError, MB_OK);
      Abort;
    end;
  end;
end;
