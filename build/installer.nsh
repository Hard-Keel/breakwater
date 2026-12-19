; SPDX-License-Identifier: PolyForm-Shield-1.0.0
; Copyright 2026 Hard Keel (https://hardkeel.com)
; Breakwater: additions to the standard Windows installer.
!include LogicLib.nsh

; ---- Sharp art on every screen scale ------------------------------------------------------------
; The installer's side panel and header are drawn once per screen scale (build/installer/*.bmp,
; made by scripts/installer-art.*). At start the installer reads the screen's scale and swaps in the
; art drawn for exactly that size, so Windows never has to stretch a small picture.
!define MUI_CUSTOMFUNCTION_GUIINIT hkGuiInit
!define MUI_CUSTOMFUNCTION_UNGUIINIT un.hkGuiInit

!macro hkArtFor PCT
  File "/oname=$PLUGINSDIR\modern-wizard.bmp" "${BUILD_RESOURCES_DIR}\installer\sidebar-${PCT}.bmp"
  File "/oname=$PLUGINSDIR\modern-header.bmp" "${BUILD_RESOURCES_DIR}\installer\header-${PCT}.bmp"
!macroend

!macro hkPickArt
  InitPluginsDir
  ; Screen scale in dots per inch: per window on Windows 10 and later, for the whole screen before that.
  StrCpy $0 0
  System::Call 'user32::GetDpiForWindow(p $HWNDPARENT) i .r0'
  ${If} $0 < 96
    System::Call 'user32::GetDC(p 0) p .r1'
    System::Call 'gdi32::GetDeviceCaps(p r1, i 88) i .r0'
    System::Call 'user32::ReleaseDC(p 0, p r1)'
  ${EndIf}
  ${If} $0 < 108
    !insertmacro hkArtFor 100
  ${ElseIf} $0 < 132
    !insertmacro hkArtFor 125
  ${ElseIf} $0 < 156
    !insertmacro hkArtFor 150
  ${ElseIf} $0 < 180
    !insertmacro hkArtFor 175
  ${ElseIf} $0 < 204
    !insertmacro hkArtFor 200
  ${ElseIf} $0 < 228
    !insertmacro hkArtFor 225
  ${ElseIf} $0 < 264
    !insertmacro hkArtFor 250
  ${Else}
    !insertmacro hkArtFor 300
  ${EndIf}
  ; The header was already drawn from the default art, so draw it again from the matching one.
  SetBrandingImage /IMGID=1046 /RESIZETOFIT "$PLUGINSDIR\modern-header.bmp"
!macroend

; Sharp text on high-resolution screens, and a solid bar rather than blocks.
; The functions sit here, after the installer's pages are set up, because the header picture box only
; exists from that point on.
!macro customHeader
  ManifestDPIAware true
  InstProgressFlags smooth

  Function hkGuiInit
    !insertmacro hkPickArt
  FunctionEnd

!ifndef BUILD_UNINSTALLER
  ; ---- A teal progress bar while installing -------------------------------------------------------
  ; Windows draws the bar in its own green unless the bar's theme is switched off first.
  Function hkInstFilesShow
    FindWindow $0 "#32770" "" $HWNDPARENT
    GetDlgItem $1 $0 1004
    System::Call 'uxtheme::SetWindowTheme(p r1, w " ", w " ")'
    SendMessage $1 0x0409 0 0x009DA95A ; bar: #5aa99d
    SendMessage $1 0x2001 0 0x00E8E6E4 ; track: light gray
  FunctionEnd
!else
  Function un.hkGuiInit
    !insertmacro hkPickArt
  FunctionEnd
!endif
!macroend

!macro customPageAfterChangeDir
  !define MUI_PAGE_CUSTOMFUNCTION_SHOW hkInstFilesShow
!macroend


; ---- For the whole computer, or for one person ------------------------------------------------------
; The standard installer is for the whole computer: it asks for administrator approval and installs to
; C:\Program Files\Hard Keel\Breakwater, with no "only for me" choice. The build for one person
; (npm run dist:win:one-person) exists only to carry older copies across: they update to it silently,
; then offer to move to Program Files.
!ifndef INSTALL_MODE_PER_ALL_USERS
!macro customInstallMode
  StrCpy $isForceCurrentInstall "1"
!macroend
!endif

!ifdef INSTALL_MODE_PER_ALL_USERS
!include FileFunc.nsh
; ---- The system update task -----------------------------------------------------------------------
; Registered (or refreshed) on every install, update included, keeping whether it's turned on.
!macro customInstall
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\update-task.ps1" -Name Breakwater -Exe "$appExe"'
  Pop $0
  DetailPrint "Update task: $0"
!macroend

; Uninstalling for good removes the task and the update folder. An update leaves both in place.
!macro customUnInstall
  ${ifNot} ${isUpdated}
    nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "\Hard Keel\Breakwater update" /F'
    Pop $0
    ${GetParent} "$INSTDIR" $1
    RMDir /r "$1\Updates\Breakwater"
    RMDir "$1\Updates"
  ${endIf}
!macroend

; A copy installed just for this person is removed by the standard installer steps before this one goes
; in (they uninstall an earlier copy for the current user too). Its settings live in the person's app
; data folder, which that removal keeps, so the new copy picks them up.
!endif
