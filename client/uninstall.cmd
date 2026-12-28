@echo off
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $n='ClassPower-LAN'; if(Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue){Stop-ScheduledTask -TaskName $n; Unregister-ScheduledTask -TaskName $n -Confirm:$false; Start-Sleep 2}; $f=Join-Path $env:ProgramW6432 'ClassPower\ClassPower.exe'; if(Test-Path $f){Remove-Item -LiteralPath $f -Force}"
exit /b %errorlevel%
