#ifndef StageDir
  #error StageDir must point to the staged NativeDNS directory
#endif
#ifndef OutputDir
  #error OutputDir must point to the installer output directory
#endif
#ifndef Configuration
  #define Configuration "Release"
#endif
#ifndef AppVersion
  #error AppVersion must be provided by the build script
#endif
#ifndef DevBuild
  #define DevBuild "0"
#endif

#if Configuration == "Debug"
  #define ConfigurationSuffix "-debug"
#else
  #define ConfigurationSuffix ""
#endif

#if (DevBuild == 1) || (DevBuild == "1")
  #define AppIdValue "{{B7A4F9E2-9C31-4E58-A1D2-8F0E5C2A4B9D}"
  #define AppNameValue "NativeDNS Dev"
  #define InstallDirName "NativeDNS-Dev"
  #define OutputBaseName "NativeDNS-" + AppVersion + "-dev-windows-x64-setup" + ConfigurationSuffix
  #define GuiExe "NativeDNS-Dev.exe"
  #define ServiceExe "NativeDNS-Dev.Service.exe"
  #define DataDir "{commonappdata}\NativeDNS-Dev"
  #define RunValueName "NativeDNS Dev"
  #define CloseFilter "NativeDNS-Dev.exe,Updater.exe,NativeDNS-Dev.Service.exe"
  #define IsDevBuild 1
#else
  #define AppIdValue "{{2F47E185-E56B-42F0-A85F-D6F276F3AF6B}"
  #define AppNameValue "NativeDNS"
  #define InstallDirName "NativeDNS"
  #define OutputBaseName "NativeDNS-" + AppVersion + "-windows-x64-setup" + ConfigurationSuffix
  #define GuiExe "NativeDNS.exe"
  #define ServiceExe "NativeDNS.Service.exe"
  #define DataDir "{commonappdata}\NativeDNS"
  #define RunValueName "NativeDNS"
  #define CloseFilter "NativeDNS.exe,Updater.exe,NativeDNS.Debug.exe,NativeDNS.GUI.exe,NativeDNS.CoreHost.exe,NativeDNSCoreHost.exe,NativeDNS.Service.exe"
  #define IsDevBuild 0
#endif

[Setup]
AppId={#AppIdValue}
AppName={#AppNameValue}
AppVersion={#AppVersion}
AppPublisher=NativeDNS
DefaultDirName={autopf}\{#InstallDirName}
DefaultGroupName={#AppNameValue}
DisableProgramGroupPage=yes
SetupIconFile=..\NativeDNS.GUI\resources\nativedns.ico
OutputDir={#OutputDir}
#if IsDevBuild
OutputBaseFilename=NativeDNS-{#AppVersion}-dev-windows-x64-setup{#ConfigurationSuffix}
#else
OutputBaseFilename=NativeDNS-{#AppVersion}-windows-x64-setup{#ConfigurationSuffix}
#endif
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayIcon={app}\{#GuiExe}
CloseApplications=yes
CloseApplicationsFilter={#CloseFilter}
SetupLogging=yes

[Tasks]
Name: "autostartgui"; Description: "Start {#AppNameValue} tray icon when Windows starts"; GroupDescription: "Startup:"
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{app}\logs"; Permissions: users-modify
Name: "{#DataDir}"; Permissions: users-modify

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#RunValueName}"; ValueData: """{app}\{#GuiExe}"" --background"; Flags: uninsdeletevalue; Tasks: autostartgui

[Icons]
Name: "{group}\{#AppNameValue}"; Filename: "{app}\{#GuiExe}"; WorkingDir: "{app}"
Name: "{group}\{#AppNameValue} (Debug)"; Filename: "{app}\{#GuiExe}"; Parameters: "--diagnostics"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppNameValue}"; Filename: "{app}\{#GuiExe}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
#if IsDevBuild
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--migrate-config --quiet"; Flags: runhidden waituntilterminated
#else
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--migrate-config ""{localappdata}\NativeDNS"" --quiet"; Flags: runhidden waituntilterminated
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--cleanup-legacy-tasks --quiet"; Flags: runhidden waituntilterminated
#endif
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--install-service --quiet"; Flags: runhidden waituntilterminated
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--start-service --quiet"; Flags: runhidden waituntilterminated
Filename: "{app}\{#GuiExe}"; Description: "Launch {#AppNameValue}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--stop-service --quiet"; Flags: runhidden skipifdoesntexist; RunOnceId: "StopNativeDNSService"
Filename: "{app}\bin\{#ServiceExe}"; Parameters: "--uninstall-service --quiet"; Flags: runhidden skipifdoesntexist; RunOnceId: "UninstallNativeDNSService"
Filename: "{app}\{#GuiExe}"; Parameters: "--cli network restore --quiet"; Flags: runhidden skipifdoesntexist; RunOnceId: "RestoreNativeDNSNetwork"
Filename: "{app}\{#GuiExe}"; Parameters: "--cli autostart disable --quiet"; Flags: runhidden skipifdoesntexist; RunOnceId: "DisableNativeDNSAutostart"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ServiceLauncher: String;
  LegacyLauncher: String;
  ResultCode: Integer;
begin
  Result := '';
  ServiceLauncher := ExpandConstant('{app}\bin\{#ServiceExe}');
  if FileExists(ServiceLauncher) then
  begin
    Exec(ServiceLauncher, '--stop-service --quiet', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);
  end;
#if !IsDevBuild
  LegacyLauncher := ExpandConstant('{app}\NativeDNS.exe');
  if FileExists(LegacyLauncher) then
  begin
    Exec(LegacyLauncher, '--cli core shutdown --quiet', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);
  end;
#endif
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    SaveStringToFile(ExpandConstant('{app}\bin\distribution'), 'executable' + #10, False);
  end;
end;
