from pathlib import Path
for update in [False,True]:
    name='ClassPower-Update' if update else 'ClassPower-LAN'
    exe='ClassPowerUpdate.exe' if update else 'ClassPower.exe'
    trigger='' if update else '<BootTrigger><Enabled>true</Enabled></BootTrigger>'
    args='<Arguments>/S</Arguments>' if update else ''
    restart='' if update else '<RestartOnFailure><Interval>PT1M</Interval><Count>5</Count></RestartOnFailure>'
    limit='PT5M' if update else 'PT0S'
    xml=f'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>{trigger}</Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>{limit}</ExecutionTimeLimit>
    {restart}
  </Settings>
  <Actions Context="System"><Exec><Command>%ProgramFiles%\\ClassPower\\{exe}</Command>{args}</Exec></Actions>
</Task>'''
    Path('installer',name+'.xml').write_text(xml,encoding='utf-16')
desktop=xml.replace('<Triggers></Triggers>','<Triggers><LogonTrigger><Enabled>true</Enabled><Delay>PT10S</Delay></LogonTrigger></Triggers>').replace('System','Desktop').replace('<UserId>S-1-5-18</UserId>','<GroupId>S-1-5-4</GroupId>').replace('HighestAvailable','LeastPrivilege').replace('ClassPowerUpdate.exe','ClassPower.exe').replace('<Arguments>/S','<Arguments>/desktop')
Path('installer/ClassPower-Desktop.xml').write_text(desktop,encoding='utf-16')
