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

[Files]
Source: "..\dist\Exitflow\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Exitflow"; Filename: "{app}\Exitflow.exe"

[Run]
Filename: "{app}\Exitflow.exe"; Description: "Launch Exitflow"; Flags: nowait postinstall skipifsilent
