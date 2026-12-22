; Mitmora Windows NSIS Installer Script (docs/PACKAGING.md §6)
;
; Invoked by `cargo xtask dist installers`:
;   makensis /INPUTCHARSET UTF8 /DAPP_VERSION=0.1.0 /DDIST_EXE=...\mitmora-desktop.exe /DOUT_FILE=...\Mitmora_0.1.0_x64-setup.exe packaging\installer.nsi
;
; Design invariants:
; - Per-user install by default (`RequestExecutionLevel user`, no UAC required).
; - Never installs CA certificates or alters OS system proxy during installation.
; - On uninstall, asks to quit Mitmora first, then invokes `mitmora-desktop.exe
;   --restore-proxy` to restore any active Mitmora-owned system proxy before removing binaries.
; - The entry in the list of installed apps stays until the binaries are gone.
; - Preserves `%APPDATA%\Mitmora` (CA private key, plugins, settings) unless the user
;   explicitly opts to remove user data.

Unicode True

!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.0.0"
!endif
!ifndef DIST_EXE
  !define DIST_EXE "..\target\release\mitmora-desktop.exe"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\target\dist\Mitmora_${APP_VERSION}_x64-setup.exe"
!endif

!define APP_NAME "Mitmora"
!define APP_PUBLISHER "Mitmora Contributors"
!define APP_URL "https://github.com/nomukii/Mitmora"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\mitmora-desktop.exe"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

LangString DESC_REMOVE_DATA ${LANG_SIMPCHINESE} "是否同时删除用户数据目录（%APPDATA%\Mitmora，包含 CA 根证书私钥与已安装插件）？$\r$\n建议选择「否」以保留现有证书和插件。"
LangString DESC_REMOVE_DATA ${LANG_ENGLISH} "Remove user data directory (%APPDATA%\Mitmora, including CA private keys and installed plugins)?$\r$\nChoose No to keep your existing certificates and plugins."

LangString APP_RUNNING ${LANG_SIMPCHINESE} "Mitmora 正在运行。请先退出（包括托盘图标和命令行程序），再重试。"
LangString APP_RUNNING ${LANG_ENGLISH} "Mitmora is running. Quit it, including the tray icon and the command line program, and try again."
LangString PROXY_NOT_RESTORED ${LANG_SIMPCHINESE} "无法恢复系统代理。如果卸载后无法上网，请在 Windows 设置的「网络和 Internet > 代理」中关闭代理服务器。"
LangString PROXY_NOT_RESTORED ${LANG_ENGLISH} "The system proxy could not be restored. If you cannot go online after uninstalling, turn off the proxy server under Network & internet > Proxy in Windows Settings."
LangString FILES_LEFT ${LANG_SIMPCHINESE} "无法删除程序文件，卸载未完成。"
LangString FILES_LEFT ${LANG_ENGLISH} "The program files could not be deleted. Mitmora is still installed."

; Goes on once the program is not running: Windows does not open it for writing until then.
!macro WaitUntilClosed PROGRAM
  !define WAIT ${__LINE__}
  retry_${WAIT}:
  IfFileExists "${PROGRAM}" 0 closed_${WAIT}
  ClearErrors
  FileOpen $0 "${PROGRAM}" a
  IfErrors 0 opened_${WAIT}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(APP_RUNNING)" /SD IDCANCEL IDRETRY retry_${WAIT}
    Abort "$(APP_RUNNING)"
  opened_${WAIT}:
  FileClose $0
  closed_${WAIT}:
  !undef WAIT
!macroend

Section "Install"
  SetOutPath "$INSTDIR"
  File "/oname=mitmora-desktop.exe" "${DIST_EXE}"
!ifdef DIST_CLI_EXE
  File "/oname=mitmora.exe" "${DIST_CLI_EXE}"
!endif

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\mitmora-desktop.exe"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe"

  ; Add/Remove Programs metadata (HKCU, per-user)
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\mitmora-desktop.exe,0"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  !insertmacro WaitUntilClosed "$INSTDIR\mitmora-desktop.exe"
  !insertmacro WaitUntilClosed "$INSTDIR\mitmora.exe"

  ; Restore OS system proxy if Mitmora still owns a recovery record (docs/PACKAGING.md §6).
  IfFileExists "$INSTDIR\mitmora-desktop.exe" 0 proxy_restored
    ExecWait '"$INSTDIR\mitmora-desktop.exe" --restore-proxy' $0
    IntCmp $0 0 proxy_restored
    MessageBox MB_OK|MB_ICONEXCLAMATION "$(PROXY_NOT_RESTORED)" /SD IDOK
  proxy_restored:

  ClearErrors
  Delete "$INSTDIR\mitmora-desktop.exe"
  Delete "$INSTDIR\mitmora.exe"
  IfErrors 0 files_deleted
    Abort "$(FILES_LEFT)"
  files_deleted:
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  DeleteRegKey HKCU "${UNINSTALL_KEY}"

  ; Preserve user data (%APPDATA%\Mitmora) by default (MB_DEFBUTTON2 = No).
  IfFileExists "$APPDATA\${APP_NAME}\*.*" 0 done_data
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(DESC_REMOVE_DATA)" IDNO done_data
    RMDir /r "$APPDATA\${APP_NAME}"
  done_data:
SectionEnd
