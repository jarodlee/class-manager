Unicode true
!include "LogicLib.nsh"
!include "x64.nsh"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClassPower-LAN"
!include "WinVer.nsh"
ManifestSupportedOS all
Var Step
Var Detail
Var Status
Var TaskTool
Var AddedUpdate
Name "机房电源客户端"
OutFile "ClassPowerSetup.exe"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES\ClassPower"
SetCompressor /SOLID lzma
ShowInstDetails nevershow
AutoCloseWindow true
VIProductVersion "1.4.1.0"
VIAddVersionKey "ProductName" "机房电源客户端"
VIAddVersionKey "FileDescription" "机房电源客户端安装程序"
VIAddVersionKey "FileVersion" "1.4.1"
VIAddVersionKey "LegalCopyright" "Class Manager"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles
LoadLanguageFile "${NSISDIR}\Contrib\Language files\SimpChinese.nlf"
!macro TaskCmd args
 nsExec::ExecToStack /TIMEOUT=30000 '"$TaskTool" ${args}'
 Pop $0
 Pop $1
 DetailPrint "任务计划程序返回 $0  $1"
!macroend
!macro CheckCmd args
 !insertmacro TaskCmd '${args}'
 ${If} $0 != 0
  StrCpy $Status "$0"
  StrCpy $Detail "$1"
  Goto rollback
 ${EndIf}
!macroend
!macro TaskPath
 StrCpy $TaskTool "$WINDIR\Sysnative\schtasks.exe"
 IfFileExists "$TaskTool" +2
 StrCpy $TaskTool "$SYSDIR\schtasks.exe"
!macroend
Function .onInit
 ${If} ${RunningX64}
  StrCpy $INSTDIR "$PROGRAMFILES64\ClassPower"
 ${Else}
  StrCpy $INSTDIR "$PROGRAMFILES\ClassPower"
 ${EndIf}
 !insertmacro TaskPath
FunctionEnd

Section "Install"
 ${If} ${RunningX64}
  SetRegView 64
 ${Else}
  SetRegView 32
 ${EndIf}
 SetOutPath "$INSTDIR"
 SetOverwrite on
 StrCpy $AddedUpdate "0"
 StrCpy $Step "解包客户端"
 StrCpy $Status "E01"
 StrCpy $Detail "请检查安装目录是否可写。"
 ClearErrors
 ${If} ${RunningX64}
  ${If} ${AtLeastWin10}
   File /oname=ClassPower.new "ClassPower.exe"
  ${Else}
   File /oname=ClassPower.new "ClassPowerLegacy.exe"
  ${EndIf}
 ${Else}
  ${If} ${AtLeastWin10}
   File /oname=ClassPower.new "ClassPower32.exe"
  ${Else}
   File /oname=ClassPower.new "ClassPowerLegacy32.exe"
  ${EndIf}
 ${EndIf}
 File "ClassPower-Desktop.xml"
 File "ClassPower-LAN.xml"
 File "ClassPower-Update.xml"
 IfErrors failed
 !insertmacro TaskCmd '/End /TN "ClassPower-Desktop"'
 !insertmacro TaskCmd '/End /TN "ClassPower-LAN"'
 Sleep 1500
 Delete "$INSTDIR\ClassPower.old"
 Delete "$INSTDIR\started-1.4.1.txt"
 StrCpy $Step "替换客户端"
 StrCpy $Status "E02"
 StrCpy $Detail "请检查旧客户端是否仍在运行或安装目录被占用。"
 IfFileExists "$INSTDIR\ClassPower.exe" 0 deploy
 ClearErrors
 Rename "$INSTDIR\ClassPower.exe" "$INSTDIR\ClassPower.old"
 IfErrors failed
 deploy:
 ClearErrors
 Rename "$INSTDIR\ClassPower.new" "$INSTDIR\ClassPower.exe"
 IfErrors rollback
 StrCpy $Step "注册开机任务"
 !insertmacro CheckCmd '/Create /TN "ClassPower-LAN" /XML "$INSTDIR\ClassPower-LAN.xml" /F'
 !insertmacro TaskCmd '/Query /TN "ClassPower-Update"'
 ${If} $0 != 0
  StrCpy $Step "注册更新任务"
  !insertmacro CheckCmd '/Create /TN "ClassPower-Update" /XML "$INSTDIR\ClassPower-Update.xml" /F'
  StrCpy $AddedUpdate "1"
 ${EndIf}
 StrCpy $Step "注册用户桌面任务"
 !insertmacro CheckCmd '/Create /TN "ClassPower-Desktop" /XML "$INSTDIR\ClassPower-Desktop.xml" /F'
 StrCpy $Step "启动客户端"
 !insertmacro CheckCmd '/Run /TN "ClassPower-LAN"'
 StrCpy $Step "等待客户端启动"
 StrCpy $Status "E05"
 StrCpy $Detail "任务已提交，15 秒内未收到启动确认。请检查任务计划程序中的 ClassPower-LAN。"
 StrCpy $2 30
 poll:
 Sleep 500
 IfFileExists "$INSTDIR\started-1.4.1.txt" started
 IntOp $2 $2 - 1
 IntCmp $2 0 rollback rollback poll
 started:
 Delete "$INSTDIR\started-1.4.1.txt"
 Delete "$INSTDIR\ClassPower-Desktop.xml"
 Delete "$INSTDIR\ClassPower-LAN.xml"
 Delete "$INSTDIR\ClassPower-Update.xml"
 WriteUninstaller "$INSTDIR\Uninstall.exe"
 WriteRegStr HKLM "${KEY}" "DisplayName" "机房电源客户端"
 WriteRegStr HKLM "${KEY}" "DisplayVersion" "1.4.1"
 WriteRegStr HKLM "${KEY}" "InstallLocation" "$INSTDIR"
 WriteRegStr HKLM "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
 WriteRegStr HKLM "${KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
 WriteRegDWORD HKLM "${KEY}" "NoModify" 1
 WriteRegDWORD HKLM "${KEY}" "NoRepair" 1
 Delete "$INSTDIR\ClassPower.old"
 MessageBox MB_OK|MB_ICONINFORMATION "机房电源客户端已安装并启动。$\r$\n约 10 秒后，请在控制台确认本机显示“已接入”。" /SD IDOK
 Goto done
 rollback:
 !insertmacro TaskCmd '/End /TN "ClassPower-Desktop"'
 !insertmacro TaskCmd '/End /TN "ClassPower-LAN"'
 Sleep 1000
 Delete "$INSTDIR\ClassPower.exe"
 ${If} $AddedUpdate == "1"
  !insertmacro TaskCmd '/Delete /TN "ClassPower-Update" /F'
 ${EndIf}
 IfFileExists "$INSTDIR\ClassPower.old" restore fresh
 restore:
 Rename "$INSTDIR\ClassPower.old" "$INSTDIR\ClassPower.exe"
 !insertmacro TaskCmd '/Run /TN "ClassPower-LAN"'
 Goto failed
 fresh:
 !insertmacro TaskCmd '/Delete /TN "ClassPower-Desktop" /F'
 !insertmacro TaskCmd '/Delete /TN "ClassPower-LAN" /F'
 failed:
 Delete "$INSTDIR\ClassPower.new"
 FileOpen $3 "$INSTDIR\install-error.txt" w
 FileWriteUTF16LE /BOM $3 "1.4.1 $Step [$Status] $Detail$\r$\n"
 FileClose $3
 MessageBox MB_ICONSTOP|MB_OK "安装失败：$Step [$Status]$\r$\n$Detail$\r$\n记录：$INSTDIR\install-error.txt" /SD IDOK
 SetErrorLevel 1
 Abort
 done:
SectionEnd

Section "Uninstall"
 ${If} ${RunningX64}
  SetRegView 64
 ${Else}
  SetRegView 32
 ${EndIf}
 !insertmacro TaskPath
 !insertmacro TaskCmd '/End /TN "ClassPower-Desktop"'
 !insertmacro TaskCmd '/End /TN "ClassPower-LAN"'
 Sleep 1500
 !insertmacro TaskCmd '/Delete /TN "ClassPower-Desktop" /F'
 !insertmacro TaskCmd '/Delete /TN "ClassPower-LAN" /F'
 !insertmacro TaskCmd '/Delete /TN "ClassPower-Update" /F'
 Delete "$INSTDIR\ClassPower.exe"
 IfFileExists "$INSTDIR\ClassPower.exe" uninstall_failed
 Delete "$INSTDIR\device.key"
 Delete "$INSTDIR\desktop.key"
 Delete "$INSTDIR\started-*.txt"
 Delete "$INSTDIR\install-error.txt"
 Delete "$INSTDIR\ClassPower-Desktop.xml"
 Delete "$INSTDIR\ClassPower-LAN.xml"
 Delete "$INSTDIR\ClassPower-Update.xml"
 Delete "$INSTDIR\ClassPowerUpdate.exe"
 DeleteRegKey HKLM "${KEY}"
 Delete "$INSTDIR\Uninstall.exe"
 RMDir "$INSTDIR"
 Goto uninstall_done
 uninstall_failed:
 MessageBox MB_ICONSTOP|MB_OK "卸载未完成，请检查管理员权限后重试。" /SD IDOK
 SetErrorLevel 1
 Abort
 uninstall_done:
SectionEnd
