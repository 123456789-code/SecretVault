#ifndef AppVersion
#error AppVersion is required
#endif
#ifndef SourceDir
#error SourceDir is required
#endif
#ifndef ReleaseDir
#error ReleaseDir is required
#endif

[Setup]
AppId={{8E6B3D1A-4C95-4F2B-9A71-2E5C7D814F60}
AppName=SecretVault
AppVersion={#AppVersion}
AppPublisher=123456789-code

DefaultDirName={autopf}\SecretVault
DefaultGroupName=SecretVault
PrivilegesRequired=admin
AppMutex=Global\SecretVault.Running
SetupIconFile=..\SecretVault.Wpf\Assets\App.ico
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19045
DisableDirPage=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
WizardStyle=modern

UninstallDisplayIcon={app}\SecretVault.exe
LicenseFile=..\LICENSE.txt
OutputDir={#ReleaseDir}
OutputBaseFilename=SecretVault-{#AppVersion}-Setup-x64
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no
Uninstallable=yes

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; Flags: unchecked

[Dirs]
; 关键：使用管理员权限安装时，自动为安装目录下的 data 目录赋予普通用户读写权限，
; 从而彻底脱离 AppData，同时程序日常无需提权即可安全读写 data\vault.json 与 settings.json。
Name: "{app}\data"; Permissions: users-modify

[Files]
; 升级覆盖安装时严格排除 data\*，绝不覆盖用户已有的加密库与配置
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "data\*"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; 覆盖升级时顺带清理 v1.0.0 遗留的多余外语卫星目录
Type: filesandordirs; Name: "{app}\cs"
Type: filesandordirs; Name: "{app}\de"
Type: filesandordirs; Name: "{app}\es"
Type: filesandordirs; Name: "{app}\fr"
Type: filesandordirs; Name: "{app}\it"
Type: filesandordirs; Name: "{app}\ja"
Type: filesandordirs; Name: "{app}\ko"
Type: filesandordirs; Name: "{app}\pl"
Type: filesandordirs; Name: "{app}\pt-BR"
Type: filesandordirs; Name: "{app}\ru"
Type: filesandordirs; Name: "{app}\tr"
Type: filesandordirs; Name: "{app}\zh-Hant"

[Icons]
Name: "{commonprograms}\SecretVault"; Filename: "{app}\SecretVault.exe"
Name: "{commondesktop}\SecretVault"; Filename: "{app}\SecretVault.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\SecretVault.exe"; Description: "立即启动 SecretVault"; Flags: nowait postinstall skipifsilent unchecked

[Code]
function GetTempFileNameW(directory, prefix: String; unique: Cardinal; file_name: String): Cardinal;
	external 'GetTempFileNameW@kernel32.dll stdcall';

function WriteAccessError(const path: String): String;
begin
	Result := '安装程序无法写入以下位置：' + #13#10 + path + #13#10#13#10;
	Result := Result + '请先从系统托盘彻底退出正在运行的 SecretVault，然后重试安装。';
end;

function CheckInstallWriteAccess: String;
var
	directory, parent_directory, probe, file_path: String;
	stream: TFileStream;
	found: TFindRec;
begin
	Result := '';
	directory := ExpandConstant('{app}');
	while not DirExists(directory) do begin
		parent_directory := ExtractFileDir(directory);
		if FileExists(directory) or (parent_directory = directory) or (parent_directory = '') then begin
			Result := WriteAccessError(directory);
			exit;
		end;
		directory := parent_directory;
	end;
	probe := StringOfChar(#0, 260);
	if GetTempFileNameW(directory, 'svt', 0, probe) = 0 then begin
		Result := WriteAccessError(directory);
		exit;
	end;
	probe := Copy(probe, 1, Pos(#0, probe) - 1);
	if not DeleteFile(probe) then begin
		Result := WriteAccessError(probe);
		exit;
	end;
	if FindFirst(ExpandConstant('{app}\unins*.*'), found) then begin
		try
			repeat
				if (CompareText(ExtractFileExt(found.Name), '.exe') = 0) or
					(CompareText(ExtractFileExt(found.Name), '.dat') = 0) then begin
					file_path := ExpandConstant('{app}\') + found.Name;
					try
						stream := TFileStream.Create(file_path, fmOpenReadWrite or fmShareDenyNone);
						stream.Free;
					except
						Result := WriteAccessError(file_path);
						exit;
					end;
				end;
			until not FindNext(found);
		finally
			FindClose(found);
		end;
	end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
	Result := CheckInstallWriteAccess;
end;
