; Instalador do GGUARD (Inno Setup 6). Gerado pelo build.bat:
;   ISCC /DAppVersion=1.0.0 installer\gguard.iss
; Instala só para o seu usuário (não pede administrador): funciona em PC de empresa.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#define AppName "GGUARD"
#define AppExe "GGUARD.exe"
; Precisa ser igual ao SetCurrentProcessExplicitAppUserModelID do gguard/gui.py:
; é o que faz as notificações aparecerem como "GGUARD" (e não "Python").
#define AppUserModelID "GGUARD.Guarda"

[Setup]
AppId={{8E3C2F4A-6B1D-4C7E-9A52-3D0F6B7C1E29}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=GGUARD
AppComments=Antivírus educacional: guarda 24h, quarentena e assinaturas online
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
DefaultDirName={localappdata}\Programs\GGUARD
DefaultGroupName=GGUARD
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=GGUARD-{#AppVersion}-instalador
SetupIconFile=..\gguard\data\gguard-icon.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CloseApplications=yes
CloseApplicationsFilter=*.exe,*.dll,*.pyd
RestartApplications=no

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "autostart"; Description: "Iniciar com o Windows (abre na bandeja, já de guarda)"
Name: "desktopicon"; Description: "Criar atalho na Área de Trabalho"; Flags: unchecked

[InstallDelete]
; Atualização: tira as bibliotecas da versão anterior antes de copiar as novas.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\dist\GGUARD\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\GGUARD"; Filename: "{app}\{#AppExe}"; AppUserModelID: "{#AppUserModelID}"
Name: "{autodesktop}\GGUARD"; Filename: "{app}\{#AppExe}"; AppUserModelID: "{#AppUserModelID}"; Tasks: desktopicon

[Registry]
; Mesmo valor que o GGUARD grava em "Iniciar com o Windows" (gguard/autostart.py).
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GGUARD"; ValueData: """{app}\{#AppExe}"" --background"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#AppExe}"; Description: "Abrir o GGUARD agora"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#AppExe}"; Parameters: "--background"; Flags: nowait runhidden; Check: WizardSilent

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "--desinstalar"; RunOnceId: "FecharGGUARD"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  Existing: String;
begin
  { Atualização: fecha painel e guarda com calma (sem mudar a configuração). }
  Existing := ExpandConstant('{app}\{#AppExe}');
  if FileExists(Existing) then
    Exec(Existing, '--parar', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep <> usPostUninstall then
    exit;
  { Também apaga o "Iniciar com o Windows" ligado pelo próprio GGUARD. }
  RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'GGUARD');
  if UninstallSilent then
    exit;
  if MsgBox('Apagar também os dados do GGUARD?' + #13#10 + #13#10 +
            'Quarentena (arquivos isolados), histórico, auditoria, assinaturas online, ' +
            'chave do abuse.ch e configurações.' + #13#10 + #13#10 +
            'Escolha "Não" para manter tudo (útil se for reinstalar).',
            mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
  begin
    DelTree(ExpandConstant('{localappdata}\GGUARD'), True, True, True);
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\GGUARD');
  end;
end;
