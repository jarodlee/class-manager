Unicode true
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!define VERSION "1.5.5"
!include "x64.nsh"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClassPower-LAN"
!include "WinVer.nsh"
ManifestSupportedOS all
Var Step
Var Detail
Var Status
Var TaskTool
Var AddedUpdate
Var Attempt
Var Delay
!ifdef REPAIR_UPDATE
 !include "WordFunc.nsh"
 Name "机房电源客户端 · 更新修复 R2"
 OutFile "ClassPowerRepair-${VERSION}.exe"
!else
 Name "机房电源客户端"
 OutFile "ClassPowerSetup.exe"
!endif
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES\ClassPower"
SetCompressor /SOLID lzma
ShowInstDetails nevershow
AutoCloseWindow true
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "机房电源客户端"
VIAddVersionKey "FileDescription" "机房电源客户端安装程序"
VIAddVersionKey "FileVersion" "${VERSION}"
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
!ifdef REPAIR_UPDATE
!macro ReadUpdateTask
 nsExec::ExecToStack /TIMEOUT=15000 '"$PLUGINSDIR\CheckUpdateTask.exe" "$INSTDIR\ClassPowerUpdate.exe"'
 Pop $0
 Pop $1
 DetailPrint "更新任务检查 [$0] $1"
!macroend
!endif
!macro CheckCmd args
 !insertmacro TaskCmd '${args}'
 ${If} $0 != 0
  StrCpy $Status "$0"
  StrCpy $Detail "$1"
  Goto rollback
 ${EndIf}
!macroend
# Setup, silent updates and uninstall share the same machine-wide lock.
# Keep the handle open until process exit, including rollback.
!macro LockSetup
 System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Global\ClassPower-LAN-Setup") p.r0 ?e'
 Pop $1
 ${If} $0 == 0
 ${OrIf} $1 == 183
  MessageBox MB_ICONEXCLAMATION|MB_OK "另一个安装、更新或卸载程序正在运行，或无法取得安装锁。请稍后再试。[$1]" /SD IDOK
  SetErrorLevel 1618
  Abort
 ${EndIf}
!macroend

# schtasks often reports only exit code 1. Do not match localized output.
# Retry only the idempotent /Create, never /Run or a timed-out process.
!macro RegisterTask name onFailure
 StrCpy $Attempt 0
 StrCpy $Delay 500
 ${Do}
  IntOp $Attempt $Attempt + 1
  !insertmacro TaskCmd '/Create /TN "${name}" /XML "$INSTDIR\${name}.xml" /F'
  ${If} $0 == "0"
   ${ExitDo}
  ${EndIf}
  StrCpy $Status "$0"
  StrCpy $Detail "$1"
  ${GetTime} "" "L" $R0 $R1 $R2 $R3 $R4 $R5 $R6
  ClearErrors
  FileOpen $3 "$INSTDIR\install-retry.txt" a
  ${IfNot} ${Errors}
   FileSeek $3 0 END
   FileWriteUTF16LE /BOM $3 "$R2-$R1-$R0 $R4:$R5:$R6  ${name}  $Attempt/5  [$Status] $Detail$\r$\n"
   FileClose $3
  ${EndIf}
  ClearErrors
  ${If} $Attempt >= 5
  ${OrIf} $Status == "timeout"
  ${OrIf} $Status == "error"
   Goto ${onFailure}
  ${EndIf}
  Sleep $Delay
  IntOp $Delay $Delay * 2
 ${Loop}
!macroend
!macro TaskPath
 StrCpy $TaskTool "$WINDIR\Sysnative\schtasks.exe"
 IfFileExists "$TaskTool" +2
 StrCpy $TaskTool "$SYSDIR\schtasks.exe"
!macroend
Function .onInit
 !insertmacro LockSetup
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
!ifdef REPAIR_UPDATE
 # This package is launched manually, never by the task being repaired.
 IfFileExists "$INSTDIR\ClassPower.exe" 0 not_applicable
 ReadRegStr $4 HKLM "${KEY}" "DisplayVersion"
 StrCmp $4 "" not_applicable
 ${VersionCompare} "$4" "${VERSION}" $5
 StrCmp $5 "2" repair_confirm
 not_applicable:
 MessageBox MB_OK|MB_ICONINFORMATION "没有检测到需要升级的旧客户端。已跳过，未修改本机。" /SD IDOK
 Goto done
 repair_confirm:
 MessageBox MB_YESNO|MB_ICONQUESTION "已安装 $4。是否修复本机更新任务并升级到 ${VERSION}？$\r$\n将重启客户端，不会重启电脑。" /SD IDNO IDYES +2
 Goto done
!endif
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
 Delete "$INSTDIR\install-retry.txt"
!ifdef REPAIR_UPDATE
 # A task can exist but be disabled or point at an outdated executable.
 # Never run the previously staged package. Keep the repaired task on rollback
 # for the existing client, and keep diagnostic data local to this PC.
 InitPluginsDir
 ClearErrors
 File /oname=$PLUGINSDIR\CheckUpdateTask.exe "CheckUpdateTask.exe"
 IfErrors failed
 StrCpy $Step "修复更新任务"
 !insertmacro ReadUpdateTask
 ${GetTime} "" "L" $R0 $R1 $R2 $R3 $R4 $R5 $R6
 ClearErrors
 FileOpen $3 "$INSTDIR\repair-task.txt" w
 ${IfNot} ${Errors}
  FileWriteUTF16LE /BOM $3 "$R2-$R1-$R0 $R4:$R5:$R6  $4 -> ${VERSION}$\r$\n修复前 [$0] $1$\r$\n"
  FileClose $3
 ${EndIf}
 !insertmacro RegisterTask "ClassPower-Update" failed
 StrCpy $Step "核对更新任务"
 !insertmacro ReadUpdateTask
 StrCpy $Status "$0"
 StrCpy $Detail "$1"
 ClearErrors
 FileOpen $3 "$INSTDIR\repair-task.txt" a
 ${IfNot} ${Errors}
  FileSeek $3 0 END
  FileWriteUTF16LE /BOM $3 "修复后 [$Status] $Detail$\r$\n"
  FileClose $3
 ${EndIf}
 ${If} $Status != "0"
  Goto failed
 ${EndIf}
!else
 # Check the update task before stopping a working client. Do not re-register
 # the task running a silent update.
 !insertmacro TaskCmd '/Query /TN "ClassPower-Update"'
 ${If} $0 != 0
  StrCpy $Step "注册更新任务"
  !insertmacro RegisterTask "ClassPower-Update" failed
  StrCpy $AddedUpdate "1"
 ${EndIf}
!endif
 !insertmacro TaskCmd '/End /TN "ClassPower-Desktop"'
 !insertmacro TaskCmd '/End /TN "ClassPower-LAN"'
 Sleep 1500
 Delete "$INSTDIR\ClassPower.old"
 Delete "$INSTDIR\started-${VERSION}.txt"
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
 !insertmacro RegisterTask "ClassPower-LAN" rollback
 StrCpy $Step "注册用户桌面任务"
 !insertmacro RegisterTask "ClassPower-Desktop" rollback
 StrCpy $Step "启动客户端"
 !insertmacro CheckCmd '/Run /TN "ClassPower-LAN"'
 StrCpy $Step "等待客户端启动"
 StrCpy $Status "E05"
 StrCpy $Detail "任务已提交，15 秒内未收到启动确认。请检查任务计划程序中的 ClassPower-LAN。"
 StrCpy $2 30
 poll:
 Sleep 500
 IfFileExists "$INSTDIR\started-${VERSION}.txt" started
 IntOp $2 $2 - 1
 IntCmp $2 0 rollback rollback poll
 started:
 Delete "$INSTDIR\started-${VERSION}.txt"
 Delete "$INSTDIR\ClassPower-Desktop.xml"
 Delete "$INSTDIR\ClassPower-LAN.xml"
 Delete "$INSTDIR\ClassPower-Update.xml"
 Delete "$INSTDIR\install-error.txt"
 WriteUninstaller "$INSTDIR\Uninstall.exe"
 WriteRegStr HKLM "${KEY}" "DisplayName" "机房电源客户端"
 WriteRegStr HKLM "${KEY}" "DisplayVersion" "${VERSION}"
 WriteRegStr HKLM "${KEY}" "InstallLocation" "$INSTDIR"
 WriteRegStr HKLM "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
 WriteRegStr HKLM "${KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
 WriteRegDWORD HKLM "${KEY}" "NoModify" 1
 WriteRegDWORD HKLM "${KEY}" "NoRepair" 1
 Delete "$INSTDIR\ClassPower.old"
!ifdef SCHOOL_TLS_ROOT
 # Managed deployment only. No remote URL, arbitrary certificate input or trust refresh.
 StrCpy $Step "安装学校内网 HTTPS 根证书"
 DetailPrint "$Step"
 ClearErrors
 File /oname=school-root.cer "school-root.cer"
 IfErrors trust_failed
 nsExec::ExecToStack /TIMEOUT=15000 '"$SYSDIR\certutil.exe" -addstore Root "$INSTDIR\school-root.cer"'
 Pop $0
 Pop $1
 StrCmp $0 "0" trust_done
 trust_failed:
 MessageBox MB_ICONEXCLAMATION|MB_OK "客户端已运行，但未能确认学校内网 HTTPS 根证书。请联系管理员核对本机证书库。" /SD IDOK
 SetErrorLevel 2
 Goto done
 trust_done:
 MessageBox MB_OK|MB_ICONINFORMATION "客户端已启动，学校内网 HTTPS 根证书已安装到本机。卸载客户端不会移除学校共用证书。" /SD IDOK
!else
 MessageBox MB_OK|MB_ICONINFORMATION "机房电源客户端已安装并启动。$\r$\n约 10 秒后，请在控制台确认本机显示“已接入”。" /SD IDOK
 !endif
 Goto done
 rollback:
 !insertmacro TaskCmd '/End /TN "ClassPower-Desktop"'
 !insertmacro TaskCmd '/End /TN "ClassPower-LAN"'
 Sleep 1000
 Delete "$INSTDIR\ClassPower.exe"
 IfFileExists "$INSTDIR\ClassPower.old" restore fresh
 restore:
 Rename "$INSTDIR\ClassPower.old" "$INSTDIR\ClassPower.exe"
 !insertmacro TaskCmd '/Run /TN "ClassPower-LAN"'
 Goto failed
 fresh:
 !insertmacro TaskCmd '/Delete /TN "ClassPower-Desktop" /F'
 !insertmacro TaskCmd '/Delete /TN "ClassPower-LAN" /F'
 failed:
 ${If} $AddedUpdate == "1"
  !insertmacro TaskCmd '/Delete /TN "ClassPower-Update" /F'
 ${EndIf}
 Delete "$INSTDIR\ClassPower.new"
 FileOpen $3 "$INSTDIR\install-error.txt" w
 FileWriteUTF16LE /BOM $3 "${VERSION} $Step [$Status] $Detail$\r$\n"
 FileClose $3
 MessageBox MB_ICONSTOP|MB_OK "安装失败：$Step [$Status]$\r$\n$Detail$\r$\n记录：$INSTDIR\install-error.txt" /SD IDOK
 SetErrorLevel 1
 Abort
 done:
SectionEnd

Section "Uninstall"
 !insertmacro LockSetup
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
 Delete "$INSTDIR\school-root.cer"
 Delete "$INSTDIR\device.key"
 Delete "$INSTDIR\desktop.key"
 Delete "$INSTDIR\started-*.txt"
 Delete "$INSTDIR\install-error.txt"
 Delete "$INSTDIR\install-retry.txt"
 Delete "$INSTDIR\repair-task.txt"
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
