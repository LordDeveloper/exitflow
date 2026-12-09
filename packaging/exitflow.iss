[Setup]
AppId=LordDeveloper.Exitflow
AppName=Exitflow
AppVersion={#AppVersion}
AppPublisher=LordDeveloper
AppPublisherURL=https://github.com/LordDeveloper/exitflow
DefaultDirName={localappdata}\Programs\Exitflow
DefaultGroupName=Exitflow
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\release-assets
OutputBaseFilename=Exitflow-Windows-x64-Setup
SetupIconFile=..\assets\exitflow.ico
UninstallDisplayIcon={app}\Exitflow.exe
Compression=lzma2/fast
SolidCompression=yes
CloseApplications=yes

[InstallDelete]
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "MicrosoftEdgeWebview2Setup.exe"; Flags: dontcopy
Source: "..\dist\Exitflow\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Exitflow"; Filename: "{app}\Exitflow.exe"

[Run]
Filename: "{app}\Exitflow.exe"; Description: "Launch Exitflow"; Flags: nowait postinstall skipifsilent
Filename: "{app}\Exitflow.exe"; Flags: nowait; Check: IsSilentUpdate

[Code]
function IsSilentUpdate: Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:EXITFLOWUPDATE|0}') = '1');
end;

function HasWebView2Runtime: Boolean;
var
  Version: String;
  Key: String;
begin
  Key := 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Result := (RegQueryStringValue(HKLM32, Key, 'pv', Version) and
             (Version <> '') and (Version <> '0.0.0.0')) or
            (RegQueryStringValue(HKCU, Key, 'pv', Version) and
             (Version <> '') and (Version <> '0.0.0.0'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ExitCode: Integer;
begin
  Result := '';
  if HasWebView2Runtime then
    Exit;
  ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
  if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'),
              '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, ExitCode) or
     not HasWebView2Runtime then
    Result := 'Microsoft Edge WebView2 Runtime could not be installed. Check your internet connection and retry.';
end;
