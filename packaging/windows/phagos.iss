; Inno Setup script for Phagos on Windows (64-bit). Built by .github/workflows/release.yml:
;   iscc /DAppVersion=0.1.0 packaging\windows\phagos.iss
; It needs administrator rights: Phagos installs a Windows service (LocalSystem).

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{8F1C2B7A-4C1E-4E8B-9F7D-2A6B5C3D1E90}
AppName=Phagos
AppVersion={#AppVersion}
AppVerName=Phagos {#AppVersion}
AppPublisher=Aryan Mitra
AppPublisherURL=https://github.com/Absurd28/Phagos_Antivirus
AppSupportURL=https://github.com/Absurd28/Phagos_Antivirus/issues
AppUpdatesURL=https://bytedock.pages.dev/software/phagos/
DefaultDirName={autopf}\Phagos
DefaultGroupName=Phagos
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=Phagos-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
LicenseFile=..\..\LICENSE
UninstallDisplayName=Phagos Antivirus
UninstallDisplayIcon={app}\phagosw.exe
WizardStyle=modern
CloseApplications=no
SetupLogging=yes

[Files]
Source: "..\..\dist\phagos\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Phagos Security"; Filename: "{app}\phagosw.exe"; Parameters: "ui"; Comment: "Antivirus designed like an immune system"

[Registry]
; the agent (notifications and the window) starts at every user's login
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Phagos agent"; ValueData: """{app}\phagosw.exe"" agent"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\phagos.exe"; Parameters: "install-windows-service"; StatusMsg: "Starting the Phagos service..."; Flags: runhidden waituntilterminated
Filename: "{app}\phagosw.exe"; Parameters: "agent"; Flags: nowait runasoriginaluser skipifsilent
Filename: "{app}\phagosw.exe"; Parameters: "ui"; Description: "Open Phagos Security"; Flags: nowait postinstall runasoriginaluser skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM phagosw.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopAgents"
Filename: "{app}\phagos.exe"; Parameters: "uninstall-windows-service"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[UninstallDelete]
Type: files; Name: "{app}\*.log"

[Code]
// An update replaces files the running service and agents hold open: stop them first.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop Phagos', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM phagosw.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(3000);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    MsgBox('Phagos is removed. Its history and quarantine stay in ' + ExpandConstant('{commonappdata}') +
           '\Phagos; delete that folder to remove them too.', mbInformation, MB_OK);
end;
