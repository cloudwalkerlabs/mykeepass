; The Windows installer: per user (no administrator rights), into
; %LOCALAPPDATA%\Programs\MyKeePass, with a Start menu shortcut and an entry
; in Settings -> Apps.
;
;   makensis /DVERSION=1.2.3 /DFILE_VERSION=1.2.3.0 /DAPP=path\to\mykeepass.exe
;            /DPROXY=path\to\mykeepass-proxy.exe /DLICENSES=path\to\THIRD_PARTY_LICENSES.html
;            /DOUT=path\to\setup.exe installer.nsi
;
; The app is installed as MyKeePass.exe and the Native Messaging proxy next
; to it as mykeepass-proxy.exe. LICENSES is the notices cargo-about wrote
; (about.toml), installed next to MyKeePass.exe with LICENSE as LICENSE.txt.

Unicode true
!include "MUI2.nsh"

!define APP_ID "dev.fanchao.MyKeePass"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"

Name "MyKeePass"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\MyKeePass"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

VIProductVersion "${FILE_VERSION}"
VIAddVersionKey "ProductName" "MyKeePass"
VIAddVersionKey "FileDescription" "MyKeePass installer"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright © 2026 Fanchao"

!define MUI_ICON "..\..\assets\windows\app_icon.ico"
!define MUI_UNICON "..\..\assets\windows\app_icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\MyKeePass.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch MyKeePass"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "MyKeePass"
  SetOutPath "$INSTDIR"
  File "/oname=MyKeePass.exe" "${APP}"
  File "/oname=mykeepass-proxy.exe" "${PROXY}"
  File "/oname=THIRD_PARTY_LICENSES.html" "${LICENSES}"
  ; makensis runs from this file's directory.
  File "/oname=LICENSE.txt" "..\..\LICENSE"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateShortcut "$SMPROGRAMS\MyKeePass.lnk" "$INSTDIR\MyKeePass.exe"

  ; The notification id (AUMID) the app sends toasts as, registered the way
  ; Windows documents for apps that aren't packaged.
  WriteRegStr HKCU "Software\Classes\AppUserModelId\${APP_ID}" "DisplayName" "MyKeePass"
  WriteRegStr HKCU "Software\Classes\AppUserModelId\${APP_ID}" "IconUri" "$INSTDIR\MyKeePass.exe"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "MyKeePass"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\MyKeePass.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "Fanchao"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/cloudwalkerlabs/mykeepass"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

; Leaves user vaults and configuration intact.
Section "Uninstall"
  Delete "$SMPROGRAMS\MyKeePass.lnk"
  Delete "$INSTDIR\MyKeePass.exe"
  Delete "$INSTDIR\mykeepass-proxy.exe"
  Delete "$INSTDIR\THIRD_PARTY_LICENSES.html"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Classes\AppUserModelId\${APP_ID}"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
