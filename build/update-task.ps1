# SPDX-License-Identifier: PolyForm-Shield-1.0.0
# Copyright 2026 Hard Keel (https://hardkeel.com)
# Sets up the Windows task that keeps a Hard Keel app up to date when it's installed for the whole
# computer. The installer runs this with administrator rights after every install, update included.
#
# The task runs the installed app with --hk-system-update as the system account, after start-up and
# about every six hours. That run checks the signed update file and installs only a release signed by
# Hard Keel (see engine/machine-update.mjs). Who may do what with the task:
#   system account and administrators: everything
#   signed-in people: see it and start it, nothing else
# Starting it is how the app asks for a waiting update to go in while nobody is using it. Starting it
# can't change what it runs, and the run takes no input from whoever started it.
param(
  [Parameter(Mandatory = $true)][ValidateSet('Breakwater', 'Benthic')][string]$Name,
  [Parameter(Mandatory = $true)][string]$Exe
)
$ErrorActionPreference = 'Stop'

# Only a program inside Program Files\Hard Keel, which only administrators can change.
$roots = @($env:ProgramW6432, $env:ProgramFiles) | Where-Object { $_ } | ForEach-Object { (Join-Path $_ 'Hard Keel').TrimEnd('\') + '\' }
$full = [System.IO.Path]::GetFullPath($Exe)
if (-not ($roots | Where-Object { $full.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) })) { exit 3 }
if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { exit 2 }

$cmd = [System.Security.SecurityElement]::Escape($full)
$start = (Get-Date).Date.AddHours(3).ToString('s')
$xml = @"
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Hard Keel</Author>
    <Description>Keeps $Name up to date with releases signed by Hard Keel (https://hardkeel.com).</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT15M</Delay>
    </BootTrigger>
    <CalendarTrigger>
      <StartBoundary>$start</StartBoundary>
      <Enabled>true</Enabled>
      <RandomDelay>PT1H</RandomDelay>
      <Repetition>
        <Interval>PT6H</Interval>
        <Duration>P1D</Duration>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>$cmd</Command>
      <Arguments>--hk-system-update</Arguments>
    </Exec>
  </Actions>
</Task>
"@

$svc = New-Object -ComObject Schedule.Service
$svc.Connect()
try { $folder = $svc.GetFolder('\Hard Keel') } catch { $folder = $svc.GetFolder('\').CreateFolder('Hard Keel') }
$task = "$Name update"
# Keep the person's choice: a task that was turned off stays off after an update.
$enabled = $true
try { $enabled = [bool]$folder.GetTask($task).Enabled } catch {}
# System and administrators: full control. Authenticated users: read and start only.
$sddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;AU)'
# 6 = create or update; 5 = run as a service account (the system account named in the task).
$registered = $folder.RegisterTask($task, $xml, 6, $null, $null, 5, $sddl)
if (-not $enabled) { $registered.Enabled = $false }
exit 0
