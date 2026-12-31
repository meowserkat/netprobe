; netprobe setup program for Windows 10/11 (64-bit), built with NSIS 3:
;   makensis /DVERSION=x.y.z /DSTAGE=<folder with netprobe.exe, README.md and CHANGELOG.md> netprobe.nsi
;
; Installs the program to C:\Program Files\netprobe and its data to C:\ProgramData\netprobe, and
; registers a service that starts with Windows. The first install asks for the admin password.
;
; Without questions, for deployment tools:  netprobe-setup.exe /S
; (set the environment variable NETPROBE_ADMIN_PASSWORD first to choose the admin password)
Unicode true
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"

; In older versions a local user can replace files in the temporary folders that the setup
; program and the uninstaller run from (CVE-2023-37378, CVE-2025-43715).
!if ${NSIS_PACKEDVERSION} < 0x03011000
  !error "NSIS 3.11 or newer is needed: https://nsis.sourceforge.io"
!endif
!ifndef VERSION
  !error "Give the version: /DVERSION=x.y.z"
!endif
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\netprobe"
!define URL "https://127.0.0.1:9000/"
!define MIN_PASSWORD 8

Name "netprobe ${VERSION}"
OutFile "netprobe-setup.exe"
InstallDir "$PROGRAMFILES64\netprobe"
RequestExecutionLevel admin
BrandingText "netprobe ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "netprobe"
VIAddVersionKey "FileDescription" "netprobe setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"

Var Password
Var Field1
Var Field2

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "netprobe ${VERSION} setup"
!define MUI_WELCOMEPAGE_TEXT "This installs netprobe, a speed test and packet loss server for your network, as a service that starts with Windows.$\r$\n$\r$\nIf netprobe is already installed it is updated. The admin password, certificates, settings and results are kept.$\r$\n$\r$\nClose any netprobe window you started yourself before you continue."
!define MUI_FINISHPAGE_TITLE "netprobe is installed and running"
!define MUI_FINISHPAGE_TEXT "Speed test: https://<this computer>:9000/$\r$\nAdmin page: https://<this computer>:9000/admin (user name: admin)$\r$\n$\r$\nThe speed test page has no link to the admin page, so keep that address.$\r$\n$\r$\nBrowsers warn about the certificate until you upload a trusted one on the admin page."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open the speed test"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenPage
!insertmacro MUI_PAGE_WELCOME
Page custom PasswordPage PasswordLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "netprobe needs 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  ; Always Program Files: users can't change files there, and this one runs as a service.
  StrCpy $INSTDIR "$PROGRAMFILES64\netprobe"
  ReadEnvStr $Password "NETPROBE_ADMIN_PASSWORD"
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\netprobe"
FunctionEnd

Function OpenPage
  ExecShell "open" "${URL}"
FunctionEnd

; First install only: an update keeps the password that is there.
Function PasswordPage
  ${If} ${FileExists} "$APPDATA\netprobe\admin-password"
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "Admin password" "Choose the password for the netprobe admin page."
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 24u "You sign in at https://<this computer>:9000/admin with the user name admin and this password. Only a hash of it is stored."
  Pop $0
  ${NSD_CreateLabel} 0 34u 100% 10u "Password (at least ${MIN_PASSWORD} characters)"
  Pop $0
  ${NSD_CreatePassword} 0 45u 70% 13u "$Password"
  Pop $Field1
  ${NSD_CreateLabel} 0 68u 100% 10u "The same password again"
  Pop $0
  ${NSD_CreatePassword} 0 79u 70% 13u "$Password"
  Pop $Field2
  ${NSD_SetFocus} $Field1
  nsDialogs::Show
FunctionEnd

Function PasswordLeave
  ${NSD_GetText} $Field1 $Password
  ${NSD_GetText} $Field2 $1
  StrLen $0 $Password
  ${If} $0 < ${MIN_PASSWORD}
    MessageBox MB_ICONEXCLAMATION "The password needs at least ${MIN_PASSWORD} characters."
    Abort
  ${EndIf}
  ${If} $Password S!= $1
    MessageBox MB_ICONEXCLAMATION "The two passwords are not the same."
    Abort
  ${EndIf}
FunctionEnd

Section "netprobe"
  ; Stop a running service first, so its program can be replaced.
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "${STAGE}\netprobe.exe"
  DetailPrint "Stopping netprobe if it is running..."
  nsExec::ExecToStack '"$PLUGINSDIR\netprobe.exe" service stop "$INSTDIR\netprobe.exe"'
  Pop $0
  Pop $1
  ${If} $0 != 0
    DetailPrint "$1"
    MessageBox MB_ICONSTOP "netprobe was not installed:$\r$\n$1" /SD IDOK
    SetErrorLevel 2
    Abort
  ${EndIf}

  SetOutPath "$INSTDIR"
  File "${STAGE}\netprobe.exe"
  File "${STAGE}\README.md"
  File "${STAGE}\CHANGELOG.md"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteINIStr "$SMPROGRAMS\netprobe.url" "InternetShortcut" "URL" "${URL}"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "netprobe"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "netprobe"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "${UNKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  SectionGetSize 0 $0
  WriteRegDWORD HKLM "${UNKEY}" "EstimatedSize" $0

  ; The password goes through the environment: other users can read a command line.
  DetailPrint "Installing and starting the netprobe service..."
  Push $Password
  System::Call 'kernel32::SetEnvironmentVariable(t "NETPROBE_ADMIN_PASSWORD", t s)'
  nsExec::ExecToStack '"$INSTDIR\netprobe.exe" service install'
  Pop $0
  Pop $1
  System::Call 'kernel32::SetEnvironmentVariable(t "NETPROBE_ADMIN_PASSWORD", t "")'
  StrCpy $Password ""
  ${If} $1 != ""
    DetailPrint "$1"
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "netprobe is installed, but its service is not running:$\r$\n$1" /SD IDOK
    SetErrorLevel 2
    Abort "The netprobe service is not running."
  ${ElseIf} $1 != ""
    MessageBox MB_ICONINFORMATION "$1" /SD IDOK
  ${EndIf}
SectionEnd

Section "Uninstall"
  DetailPrint "Removing the netprobe service..."
  nsExec::ExecToLog '"$INSTDIR\netprobe.exe" service uninstall'
  Pop $0
  Sleep 1000

  ; An uninstall without questions keeps the data. RMDir /r would follow links in the folder.
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Also delete the netprobe data in $APPDATA\netprobe (admin password, certificates, settings and all results)?$\r$\n$\r$\nChoose No to keep it for a later install." /SD IDNO IDNO keep
    nsExec::ExecToStack '"$INSTDIR\netprobe.exe" service remove-data'
    Pop $0
    Pop $1
    ${If} $0 != 0
      MessageBox MB_ICONEXCLAMATION "The netprobe data was not deleted:$\r$\n$1" /SD IDOK
    ${EndIf}
  keep:

  Delete "$INSTDIR\netprobe.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\CHANGELOG.md"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\netprobe.url"
  DeleteRegKey HKLM "${UNKEY}"
SectionEnd
