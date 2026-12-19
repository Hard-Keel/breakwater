// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// This Windows computer: drive encryption, firewall, updates, virus protection, ways in, Wi-Fi, DNS,
// VPN, the tracking settings and the programs that start with Windows. Look only: one PowerShell read, no admin rights needed, nothing changed.
// Every read happens in gatherWindows(); every judgment in windowsFindings(), which is pure so the
// tests can feed it the facts from real machines.
import { runPs } from "./powershell.mjs";
import { diag } from "./diag.mjs";
import { defaultBrowserKey } from "./browsers.mjs";
import { isPublic } from "./listening.mjs";

// ---------- the one read ----------

/**
 * Everything this module needs, read in one PowerShell run as JSON. Each part is wrapped so one
 * missing command (Home editions, Server, older builds) never stops the rest.
 */
export const GATHER_PS = String.raw`
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$o = [ordered]@{}
$sw = [Diagnostics.Stopwatch]::StartNew(); $sent = @{}
function Flush($label) {
  foreach ($k in @($o.Keys)) { if (-not $sent.ContainsKey($k)) { $sent[$k] = 1; $j = 'null'; try { if ($null -ne $o[$k]) { $j = ConvertTo-Json -InputObject $o[$k] -Depth 6 -Compress } } catch { $j = 'null' }; [Console]::Out.WriteLine('@@part ' + $k + ' ' + ($j -replace '\r?\n', ' ')) } }
  $i = 0; foreach ($e in @($Error)) { if ($i -lt 3) { [Console]::Out.WriteLine('@@err ' + $label + ' ' + ((([string]$e) -replace '\s+', ' ').Trim())) }; $i++ }
  $Error.Clear()
  [Console]::Out.WriteLine('@@time ' + $label + ' ' + $sw.ElapsedMilliseconds); $sw.Restart(); [Console]::Out.Flush()
}
function Reg($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { if ($Error.Count) { $Error.RemoveAt(0) }; $null } }
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$o.os = [ordered]@{ product = [string](Reg $cv 'ProductName'); edition = [string](Reg $cv 'EditionID'); displayVersion = [string](Reg $cv 'DisplayVersion'); build = [string](Reg $cv 'CurrentBuildNumber'); ubr = (Reg $cv 'UBR'); installType = [string](Reg $cv 'InstallationType') }
Flush 'os'
try { $o.bitlocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
if ($null -eq $o.bitlocker -or [string]$o.bitlocker -eq '') { try { $o.bitlocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {} }
Flush 'bitlocker'
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$o.diskTools = [ordered]@{
  veracrypt = (Test-Path (Join-Path $env:ProgramFiles 'VeraCrypt\VeraCrypt.exe'))
  veracryptStart = (Reg "$svc\veracrypt" 'Start')
  filters = ((@(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}' 'UpperFilters') + @(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{71a27cdd-812a-11d0-bec7-08002be2f20b}' 'UpperFilters')) -join ',')
  dcrypt = (Reg "$svc\dcrypt" 'Start')
  symantec = (Reg "$svc\PGPwded" 'Start')
}
Flush 'diskTools'
try { $o.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } }) } catch {}
try { $o.firewallNetsh = (netsh advfirewall show allprofiles state) -join "` + "`" + String.raw`n" } catch {}
try { $o.firewallProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } }) } catch {}
Flush 'firewall'
try { $o.profiles = @(Get-NetConnectionProfile | ForEach-Object { [ordered]@{ alias = [string]$_.InterfaceAlias; index = [int]$_.InterfaceIndex; category = [string]$_.NetworkCategory } }) } catch {}
Flush 'profiles'
$o.updates = [ordered]@{ history = @() }
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $s.GetTotalHistoryCount()
  if ($n -gt 0) { $o.updates.history = @($s.QueryHistory(0, [Math]::Min($n, 120)) | Where-Object { $_.Operation -eq 1 } | ForEach-Object { [ordered]@{ title = [string]$_.Title; date = $_.Date.ToUniversalTime().ToString('o'); result = [int]$_.ResultCode } }) }
} catch {}
try { $hf = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($hf) { $o.updates.lastHotfix = $hf.InstalledOn.ToUniversalTime().ToString('o') } } catch {}
$o.updates.rebootPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
Flush 'updates'
try { $mp = Get-MpComputerStatus -ErrorAction Stop; $o.defender = [ordered]@{ service = [bool]$mp.AMServiceEnabled; antivirus = [bool]$mp.AntivirusEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled; sigAgeDays = [int]$mp.AntivirusSignatureAge; tamper = [bool]$mp.IsTamperProtected; mode = [string]$mp.AMRunningMode; behavior = [bool]$mp.BehaviorMonitorEnabled; quickScanAgeDays = [int]$mp.QuickScanAge } } catch {}
try { $pf = Get-MpPreference -ErrorAction Stop; if ($o.defender) { $o.defender.cfa = [int]$pf.EnableControlledFolderAccess; $o.defender.pua = [int]$pf.PUAProtection; $o.defender.cloud = [int]$pf.MAPSReporting; $o.defender.network = [int]$pf.EnableNetworkProtection } } catch {}
Flush 'defender'
try { $o.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } }) } catch {}
Flush 'av'
$o.rdp = [ordered]@{ deny = (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'); nla = (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') }
# Remote Desktop sign-ins in the last two weeks, with the address they came from. Read only to tell sign-ins from
# the home network or a VPN apart from ones from the open internet; the addresses stay on this computer.
try {
  $o.rdpSignIns = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = (Get-Date).AddDays(-14) } -MaxEvents 200 -ErrorAction Stop | ForEach-Object {
    $x = [xml]$_.ToXml(); [ordered]@{ at = $_.TimeCreated.ToUniversalTime().ToString('o'); from = [string]$x.Event.UserData.EventXML.Address }
  } | Where-Object { $_.from -match '^[0-9a-fA-F:.]+$' })
} catch {}
# Failed sign-ins in the last day, counted by where they came from. Windows lets only administrators read this,
# so on most computers it is simply skipped.
try {
  $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 2000 -ErrorAction Stop)
  $o.failedSignIns = [ordered]@{ count = $fail.Count; from = @($fail | ForEach-Object { @(([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' } | ForEach-Object { [string]$_.'#text' }) } | Where-Object { $_ -match '^[0-9a-fA-F:.]+$' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { [ordered]@{ ip = $_.Name; count = $_.Count } }) }
} catch {}
$o.remoteAssistance = (Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp')
try { $o.smb1 = [ordered]@{ client = [string](Get-CimInstance Win32_SystemDriver -Filter "Name='mrxsmb10'").State; server = [string](Get-CimInstance Win32_SystemDriver -Filter "Name='srv'").State } } catch {}
$o.uac = [ordered]@{ lua = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'); consent = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin') }
Flush 'settings'
try { $o.wakeLock = (powercfg /query SCHEME_CURRENT SUB_NONE CONSOLELOCK) -join "` + "`" + String.raw`n" } catch {}
Flush 'wakeLock'
try { $o.listening = @(Get-NetTCPConnection -State Listen | ForEach-Object { [ordered]@{ addr = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess } }) } catch {}
try { $o.listenUdp = @(Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' } | ForEach-Object { [ordered]@{ addr = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess } } | Select-Object -First 400) } catch {}
try { $o.outbound = @(Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0$)' } | ForEach-Object { [ordered]@{ remote = [string]$_.RemoteAddress; port = [int]$_.RemotePort; pid = [int]$_.OwningProcess } } | Select-Object -First 600) } catch {}
Flush 'listening'
try { $o.processes = @(Get-Process | ForEach-Object { [ordered]@{ pid = [int]$_.Id; name = [string]$_.ProcessName; path = [string]$_.Path } }) } catch {}
Flush 'processes'
# Programs that take or make network connections from a folder anyone can write to: who signed them.
try {
  $ids = @{}
  foreach ($x in @($o.listening) + @($o.listenUdp)) { if ($x -and [string]$x.addr -notmatch '^(127\.|::1$)') { $ids[[int]$x.pid] = 1 } }
  foreach ($x in @($o.outbound)) { if ($x) { $ids[[int]$x.pid] = 1 } }
  $paths = @($o.processes | Where-Object { $ids.ContainsKey([int]$_.pid) -and $_.path -match '\\AppData\\|\\Temp\\|\\Users\\Public\\|\\ProgramData\\|\\Downloads\\' } | ForEach-Object { $_.path } | Sort-Object -Unique | Select-Object -First 25)
  $o.netProgs = @($paths | ForEach-Object { $g = Get-AuthenticodeSignature -LiteralPath $_; [ordered]@{ path = [string]$_; status = [string]$g.Status; signer = [string]$g.SignerCertificate.Subject } })
} catch {}
Flush 'netProgs'
# Inbound firewall rules that let anything in, or let in a program from a folder anyone can write to.
try {
  $fr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
  $o.fwRules = @($fr.PSObject.Properties | Where-Object { $_.Value -is [string] -and $_.Value -match '\|Action=Allow\|' -and $_.Value -match '\|Dir=In\|' -and $_.Value -match '\|Active=TRUE\|' -and ($_.Value -notmatch '\|(App|Svc)=' -or $_.Value -match 'App=[^|]*(\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\AppData\\)') } | ForEach-Object { [string]$_.Value } | Select-Object -First 300)
} catch {}
Flush 'fwRules'
try {
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  $o.apps = @(Get-ItemProperty $keys | Where-Object DisplayName | ForEach-Object { [string]$_.DisplayName } | Sort-Object -Unique | Select-Object -First 800)
} catch {}
Flush 'apps'
# Microsoft's own list of trusted certificates, as Windows last fetched it: signed by Microsoft and kept in the
# registry. A certificate on it that Windows added by itself is no sign of anything. Only the list's fingerprints
# are read; if it is missing or its signature doesn't hold, every new certificate is treated as unknown.
$msRoots = New-Object 'System.Collections.Generic.HashSet[string]'
$o.computer = [string]$env:COMPUTERNAME
$o.msRootList = 0
try {
  $enc = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate' -Name EncodedCtl -ErrorAction Stop).EncodedCtl
  Add-Type -AssemblyName System.Security
  $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
  $cms.Decode([byte[]]$enc)
  $cms.CheckSignature($true)
  $signer = $cms.SignerInfos[0].Certificate
  $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = 'NoCheck'
  $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
  [void]$chain.Build($signer)
  $top = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
  if ($top -in 'CDD4EEAE6000AC7F40C3802C171E30148030C072', '8F43288AD272F3103B6FB1428485EA3014C0BCFE', '3B1EFD3A66EA28B16697394703A72CA340A05BD5', 'A43489159A520F0D93D032CCAF37E7FE20A8B419') {
    $b = $cms.ContentInfo.Content
    for ($i = 0; $i -lt $b.Length - 21; $i++) { if ($b[$i] -eq 4 -and $b[$i + 1] -eq 20) { [void]$msRoots.Add([BitConverter]::ToString($b, $i + 2, 20).Replace('-', '')) } }
    $o.msRootList = $msRoots.Count
  }
} catch {}
try {
  $lm = @{}; Get-ChildItem Cert:\LocalMachine\Root | ForEach-Object { $lm[[string]$_.Thumbprint] = 1 }
  $seen = @{}
  $o.roots = @(@(Get-ChildItem Cert:\LocalMachine\Root) + @(Get-ChildItem Cert:\CurrentUser\Root) | ForEach-Object {
    $t = [string]$_.Thumbprint
    if (-not $seen.ContainsKey($t)) {
      $seen[$t] = 1
      $bits = 0; try { $bits = [int]$_.PublicKey.Key.KeySize } catch { try { $bits = [int]$_.PublicKey.GetECDsaPublicKey().KeySize } catch {} }
      [ordered]@{ subject = [string]$_.Subject; issuer = [string]$_.Issuer; user = -not $lm.ContainsKey($t); thumb = $t; ms = $msRoots.Contains($t)
        added = $(try { $_.NotBefore.ToUniversalTime().ToString('o') } catch { '' }); until = $(try { $_.NotAfter.ToUniversalTime().ToString('o') } catch { '' })
        key = [bool]$_.HasPrivateKey; sig = [string]$_.SignatureAlgorithm.FriendlyName; alg = [string]$_.PublicKey.Oid.FriendlyName; bits = $bits }
    }
  })
} catch {}
Flush 'roots'
try { $o.wlan = (netsh wlan show interfaces) -join "` + "`" + String.raw`n" } catch {}
Flush 'wlan'
try {
  $o.wlanProfiles = @()
  $names = @(netsh wlan show profiles | Select-String -Pattern 'All User Profile\s*:\s*(.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value.Trim() } | Select-Object -First 40)
  foreach ($nm in $names) { $o.wlanProfiles += [ordered]@{ name = $nm; text = (netsh wlan show profile name="$nm") -join "` + "`" + String.raw`n" } }
} catch {}
Flush 'wlanProfiles'
try { $o.adapters = @(Get-NetAdapter | ForEach-Object { [ordered]@{ name = [string]$_.Name; desc = [string]$_.InterfaceDescription; status = [string]$_.Status; index = [int]$_.ifIndex } }) } catch {}
Flush 'adapters'
try { $o.dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { [ordered]@{ index = [int]$_.InterfaceIndex; alias = [string]$_.InterfaceAlias; servers = @($_.ServerAddresses) } }) } catch {}
Flush 'dns'
try { $o.routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1' } | ForEach-Object { [ordered]@{ prefix = [string]$_.DestinationPrefix; index = [int]$_.ifIndex; metric = [int]$_.RouteMetric } }) } catch {}
Flush 'routes'
$o.privacy = [ordered]@{
  adId = (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled')
  diag = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' 'AllowTelemetry')
  diagPolicy = (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry')
  tailored = (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' 'TailoredExperiencesWithDiagnosticDataEnabled')
  location = [string](Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' 'Value')
  locationUser = [string](Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' 'Value')
  recallSnapshots = (Test-Path (Join-Path $env:LOCALAPPDATA 'CoreAIPlatform.00\UKP'))
  recallPolicy = (Reg 'HKCU:\Software\Policies\Microsoft\Windows\WindowsAI' 'DisableAIDataAnalysis')
}
Flush 'privacy'
try {
  $st = @()
  $runKeys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
  foreach ($k in $runKeys) { $p = Get-ItemProperty $k; if ($p) { foreach ($n in $p.PSObject.Properties) { if ($n.Name -notlike 'PS*') { $st += [ordered]@{ source = 'run'; name = [string]$n.Name; command = [string]$n.Value } } } } }
  $sh = New-Object -ComObject WScript.Shell
  foreach ($d in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) { if ($d) { Get-ChildItem -LiteralPath $d -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object { $c = $_.FullName; if ($_.Extension -eq '.lnk') { try { $l = $sh.CreateShortcut($_.FullName); $c = ('"' + $l.TargetPath + '" ' + $l.Arguments).Trim() } catch {} }; $st += [ordered]@{ source = 'folder'; name = [string]$_.BaseName; command = [string]$c } } } }
  Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' -and ($_.Triggers | Where-Object { $_.CimClass.CimClassName -in 'MSFT_TaskLogonTrigger', 'MSFT_TaskBootTrigger' }) } | Select-Object -First 40 | ForEach-Object { $tn = [string]$_.TaskName; $tf = [string]$_.TaskPath; foreach ($a in $_.Actions) { if ($a.Execute) { $st += [ordered]@{ source = 'task'; name = $tn; folder = $tf; command = ('"' + $a.Execute + '" ' + $a.Arguments).Trim() } } } }
  $o.startup = @($st | Select-Object -First 80 | ForEach-Object {
    $cmd = [Environment]::ExpandEnvironmentVariables([string]$_.command)
    $path = if ($cmd -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($cmd -match '^\s*(\S+?\.(exe|bat|cmd|vbs|js|ps1|scr|com))(\s|$)') { $Matches[1] } else { ($cmd.Trim() -split '\s+')[0] }
    if ($path -match 'rundll32(\.exe)?$' -and $cmd -match 'rundll32(\.exe)?"?\s+"?([^",]+)') { $path = $Matches[2].Trim() }
    $sig = $null; $signer = ''
    if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { $s = Get-AuthenticodeSignature -LiteralPath $path; $sig = [string]$s.Status; if ($s.SignerCertificate) { $signer = [string]$s.SignerCertificate.Subject } }
    [ordered]@{ source = $_.source; name = $_.name; folder = [string]$_.folder; command = [string]$_.command; path = [string]$path; signature = $sig; signer = $signer }
  })
} catch {}
Flush 'startup'
try {
  $is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
  $o.proxy = [ordered]@{ enabled = (Reg $is 'ProxyEnable'); server = [string](Reg $is 'ProxyServer'); pac = [string](Reg $is 'AutoConfigURL'); winhttp = ((netsh winhttp show proxy) -join ' ') }
} catch {}
Flush 'proxy'
try {
  $o.tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } | Select-Object -First 150 | ForEach-Object {
    $t = $_; $a = @($t.Actions | Where-Object Execute)[0]
    $exe = if ($a) { [Environment]::ExpandEnvironmentVariables([string]$a.Execute).Trim('"') } else { '' }
    $sig = $null
    if ($exe -and $exe -notlike "$env:SystemRoot\*" -and $exe -notlike "$env:ProgramFiles*" -and (Test-Path -LiteralPath $exe -PathType Leaf)) { $sig = [string](Get-AuthenticodeSignature -LiteralPath $exe).Status }
    [ordered]@{ name = [string]$t.TaskName; folder = [string]$t.TaskPath; path = $exe; args = if ($a) { [string]$a.Arguments } else { '' }; signature = $sig }
  })
} catch {}
Flush 'tasks'
$ua = 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations'
# Newer Windows 11 keeps the choice in UserChoiceLatest\ProgId and can leave an old UserChoice behind,
# so read every place, and ask Windows itself which program opens https links. Only the file name of
# that program is kept, never its folder.
$o.defaultBrowserReads = [ordered]@{
  httpsLatestKey = [string](Reg "$ua\https\UserChoiceLatest\ProgId" 'ProgId'); httpsLatest = [string](Reg "$ua\https\UserChoiceLatest" 'ProgId'); https = [string](Reg "$ua\https\UserChoice" 'ProgId')
  httpLatestKey = [string](Reg "$ua\http\UserChoiceLatest\ProgId" 'ProgId'); httpLatest = [string](Reg "$ua\http\UserChoiceLatest" 'ProgId'); http = [string](Reg "$ua\http\UserChoice" 'ProgId')
}
try {
  Add-Type -Namespace HardKeelBw -Name Assoc -ErrorAction Stop -MemberDefinition '[DllImport("shlwapi.dll", CharSet = CharSet.Unicode)] public static extern uint AssocQueryString(uint flags, uint str, string assoc, string extra, System.Text.StringBuilder outText, ref uint outLen);'
  foreach ($k in @(@{ n = 'windowsProgId'; s = 20 }, @{ n = 'windowsExe'; s = 2 })) {
    $sb = New-Object System.Text.StringBuilder 1024; $len = [uint32]1024
    if ([HardKeelBw.Assoc]::AssocQueryString(0x1000, $k.s, 'https', [NullString]::Value, $sb, [ref]$len) -eq 0) { $o.defaultBrowserReads[$k.n] = if ($k.s -eq 2) { Split-Path -Leaf $sb.ToString() } else { $sb.ToString() } }
  }
} catch { if ($Error.Count) { $Error.RemoveAt(0) } }
Flush 'defaultBrowser'
$o.habits = [ordered]@{
  admin = $(try { [bool]((whoami /groups) -match 'S-1-5-32-544') } catch { $null })
  smartscreen = [string](Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled')
  smartscreenPolicy = (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen')
  pausedUntil = [string](Reg 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime')
  pausedQuality = [string](Reg 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseQualityUpdatesEndTime')
  saverActive = [string](Reg 'HKCU:\Control Panel\Desktop' 'ScreenSaveActive')
  saverSecure = [string](Reg 'HKCU:\Control Panel\Desktop' 'ScreenSaverIsSecure')
  saverTimeout = [string](Reg 'HKCU:\Control Panel\Desktop' 'ScreenSaveTimeOut')
  saverExe = [string](Reg 'HKCU:\Control Panel\Desktop' 'SCRNSAVE.EXE')
  inactivity = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')
  dynamicLock = (Reg 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'EnableGoodbye')
  sleep = $(try { (powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE) -join ' ' } catch { '' })
  displayOff = $(try { (powercfg /query SCHEME_CURRENT SUB_VIDEO VIDEOIDLE) -join ' ' } catch { '' })
  modernStandby = $(try { [bool]((((powercfg /a) -join ' ') -split 'not available')[0] -match 'S0 Low Power Idle') } catch { $null })
  delayLock = (Reg 'HKCU:\Control Panel\Desktop' 'DelayLockInterval')
}
Flush 'habits'
try {
  $dl = $null; try { $dl = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path } catch {}
  if (-not $dl) { $dl = Join-Path $env:USERPROFILE 'Downloads' }
  $cut = (Get-Date).AddDays(-30)
  $o.downloads = @(Get-ChildItem -LiteralPath $dl -File | Where-Object { $_.LastWriteTime -gt $cut -and $_.Extension -in '.exe', '.msi', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.com' } | Select-Object -First 40 | ForEach-Object {
    $z = $null; try { if (((Get-Content -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction Stop) -join ' ') -match 'ZoneId=(\d)') { $z = [int]$Matches[1] } } catch {}
    [ordered]@{ ext = [string]$_.Extension; zone = $z; signature = [string](Get-AuthenticodeSignature -LiteralPath $_.FullName).Status }
  })
} catch {}
Flush 'downloads'
try { $o.isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
Flush 'isAdmin'
[Console]::Out.WriteLine('@@done')
[Console]::Out.Flush()
`;

export const GATHER_PARTS = (GATHER_PS.match(/^Flush '/gm) || []).length;

/**
 * Turns the read's output into facts. Each part arrives on its own line as it is read, so a part
 * that hangs or fails still leaves the others. Also returns how long each part took and any errors.
 */
export function parseGather(text) {
  const facts = {}, times = [], errors = [];
  let done = false;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    let m;
    if ((m = line.match(/^@@part (\S+) (.*)$/))) { try { facts[m[1]] = JSON.parse(m[2]); } catch { errors.push({ label: m[1], text: "its answer couldn't be read" }); } }
    else if ((m = line.match(/^@@time (\S+) (\d+)$/))) times.push({ label: m[1], ms: Number(m[2]) });
    else if ((m = line.match(/^@@err (\S+) (.*)$/))) errors.push({ label: m[1], text: m[2] });
    else if (line === "@@done") done = true;
  }
  return { facts: Object.keys(facts).length ? facts : null, times, errors, done };
}

/** Runs the read. Resolves the facts (whatever parts came back), or null when nothing did. */
export function gatherWindows({ timeoutMs = 180_000, spawnFn } = {}) {
  const started = Date.now();
  return new Promise((resolve) => {
    let out = "", over = false, timer = null;
    const finish = (why) => {
      if (over) return;
      over = true;
      clearTimeout(timer);
      const r = parseGather(out);
      const secs = ((Date.now() - started) / 1000).toFixed(1);
      const slow = [...r.times].sort((x, y) => y.ms - x.ms).slice(0, 3).map((t) => `${t.label} ${(t.ms / 1000).toFixed(1)}s`).join(", ");
      const got = r.facts ? Object.keys(r.facts).length : 0;
      diag("pc read", `${why} after ${secs}s: ${got} of ${GATHER_PARTS} parts came back${r.done ? "" : ", and it didn't reach the end"}${slow ? `. Slowest: ${slow}` : ""}`);
      if (!r.done && r.times.length) diag("pc read", `it stopped after the part called "${r.times.at(-1).label}"`);
      for (const e of r.errors.slice(0, 12)) diag("pc read", `${e.label}: ${e.text.slice(0, 300)}`);
      resolve(r.facts);
    };
    let c;
    try { c = runPs(GATHER_PS, { what: "pc read", quietExit: true, ...(spawnFn ? { spawnFn } : {}) }); }
    catch (e) { diag("pc read", `PowerShell couldn't be started: ${e.message}`); return resolve(null); }
    c.stdout?.setEncoding?.("utf8");
    c.stdout?.on?.("data", (d) => { out += d; if (out.length > 32 * 1024 * 1024) out = out.slice(-32 * 1024 * 1024); });
    c.on("error", () => finish("PowerShell couldn't start"));
    c.on("close", () => finish("finished"));
    c.on("exit", () => setTimeout(() => finish("finished"), 1500));
    timer = setTimeout(() => { try { c.kill(); } catch {} finish(`gave up waiting (${timeoutMs / 1000}s)`); }, timeoutMs);
  });
}

// ---------- small readers, exported for the tests ----------

const DAY = 86_400_000;
const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
const low = (s) => String(s ?? "").toLowerCase();
const matchAny = (text, patterns) => patterns.some((p) => new RegExp(p, "i").test(text));

/** BitLocker state from the shell's System.Volume.BitLockerProtection value. */
/**
 * Drive encryption from a tool other than BitLocker. VeraCrypt sets its driver to load at boot, and adds it
 * as a disk filter, only when it encrypts the Windows drive itself; DiskCryptor and Symantec work the same way.
 */
export function otherEncryption(t) {
  if (!t) return null;
  if (atBoot(t.veracryptStart) || /\bveracrypt\b/i.test(String(t.filters || ""))) return "VeraCrypt";
  if (atBoot(t.dcrypt) || /\bdcrypt\b/i.test(String(t.filters || ""))) return "DiskCryptor";
  if (atBoot(t.symantec) || /\bPGPwded\b/i.test(String(t.filters || ""))) return "Symantec Encryption";
  return null;
}
/** A driver's Start value is 0 (loads at boot). A missing driver reads as null, and Number(null) is 0, so check first. */
const atBoot = (v) => (typeof v === "number" || (typeof v === "string" && /^\s*\d+\s*$/.test(v))) && Number(v) === 0;

/**
 * Which browser opens web links. Windows' own answer comes first (the program it would start, then its
 * ProgId), then the newer UserChoiceLatest key, then the classic UserChoice. When Windows can't be
 * asked and the places disagree, say nothing rather than guess.
 */
export function pickDefaultBrowser(facts) {
  const r = facts?.defaultBrowserReads;
  if (!r) return String(facts?.defaultBrowser || "");
  if (r.windowsExe && defaultBrowserKey(r.windowsExe) !== "other") return String(r.windowsExe);
  if (r.windowsProgId) return String(r.windowsProgId);
  const latest = r.httpsLatestKey || r.httpsLatest;
  if (latest) return String(latest);
  const seen = [r.https, r.httpLatestKey || r.httpLatest, r.http].filter(Boolean).map(String);
  const keys = new Set(seen.map(defaultBrowserKey));
  return keys.size === 1 ? seen[0] : "";
}

export function bitlockerState(v) {
  return { 1: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended", 6: "on", 7: "on", 8: "waiting" }[Number(v)] || "unknown";
}

/** Security Center's productState: is the product on, and are its definitions current? */
export function productState(state) {
  const s = Number(state);
  if (!Number.isFinite(s)) return { on: null, current: null };
  const mid = (s >> 8) & 0xff;
  return { on: mid === 0x10 || mid === 0x11, current: (s & 0xff) === 0x00 };
}

/** The security part of "netsh wlan show interfaces": SSID, authentication, cipher. */
export function parseWlanInterface(text) {
  const t = String(text || "");
  if (/location permission|location services/i.test(t)) return { blocked: "location" };
  if (!/^\s*State\s*:\s*connected/im.test(t)) return null;
  const field = (name) => t.match(new RegExp(`^\\s*${name}\\s*:\\s*(.+)$`, "im"))?.[1]?.trim();
  return { ssid: field("SSID"), auth: wifiAuth(field("Authentication")), cipher: field("Cipher") || "" };
}

/** Plain name for a Wi-Fi authentication label. */
export function wifiAuth(raw) {
  const s = String(raw || "").trim();
  if (!s) return "unknown";
  if (/^open$/i.test(s)) return "open";
  if (/^shared$|wep/i.test(s)) return "wep";
  if ((/^wpa3/i.test(s) && /transition|wpa2/i.test(s)) || /^wpa2-mariner$/i.test(s)) return "wpa2/wpa3";
  const m = s.match(/^WPA(\d)?-?(Personal|Enterprise|PSK)?/i);
  if (!m) return "unknown";
  return m[1] === "3" ? "wpa3" : m[1] === "2" ? "wpa2" : "wpa";
}

/** One saved Wi-Fi network from "netsh wlan show profile name=...". */
export function parseWlanProfile(name, text) {
  const t = String(text || "");
  const auth = wifiAuth(t.match(/^\s*Authentication\s*:\s*(.+)$/im)?.[1]);
  const auto = /^\s*Connection mode\s*:\s*Connect automatically/im.test(t);
  return { name, auth, auto };
}

/** Does the computer ask for the password when it wakes? From powercfg's CONSOLELOCK. */
export function parseWakeLock(text) {
  const t = String(text || "");
  const ac = t.match(/Current AC Power Setting Index:\s*0x([0-9a-f]+)/i);
  const dc = t.match(/Current DC Power Setting Index:\s*0x([0-9a-f]+)/i);
  if (!ac && !dc) return null;
  return { ac: ac ? parseInt(ac[1], 16) !== 0 : null, dc: dc ? parseInt(dc[1], 16) !== 0 : null };
}

/** Firewall profile states, from Get-NetFirewallProfile or, failing that, netsh. */
export function firewallStates(facts) {
  const out = {};
  for (const p of arr(facts.firewall)) if (p?.name) out[low(p.name)] = /^true$/i.test(p.enabled) ? true : /^false$/i.test(p.enabled) ? false : null;
  if (!Object.keys(out).length && facts.firewallNetsh) {
    let cur = null;
    for (const line of String(facts.firewallNetsh).split(/\r?\n/)) {
      const h = line.match(/^(Domain|Private|Public) Profile Settings/i);
      if (h) cur = low(h[1]);
      const st = line.match(/^State\s+(ON|OFF)/i);
      if (cur && st) out[cur] = /on/i.test(st[1]);
    }
  }
  return out;
}

/** The date of the last Windows update that installed, ignoring virus-definition updates. */
export function lastOsUpdate(updates) {
  const OS = /cumulative update for windows|security update for windows|feature update to windows|update for windows 1[01]|windows 1[01],? version \d/i;
  const NOT = /defender|security intelligence|antimalware|definition update|malicious software removal/i;
  const ok = arr(updates?.history).filter((h) => h && h.result === 2 && OS.test(h.title) && !NOT.test(h.title)).map((h) => Date.parse(h.date)).filter(Number.isFinite);
  if (ok.length) return Math.max(...ok);
  const hf = Date.parse(updates?.lastHotfix ?? "");
  return Number.isFinite(hf) ? hf : null;
}

/** Support status from the build and edition, against the threat file's dates. */
export function windowsSupport(os, table, now = Date.now()) {
  const build = Number(os?.build);
  if (!Number.isFinite(build)) return null;
  const enterprise = /enterprise|education|iot/i.test(os?.edition || "");
  const row = [...table].sort((a, b) => b.build - a.build).find((r) => build >= r.build && build < r.build + 100);
  if (!row) {
    const newest = Math.max(...table.map((r) => r.build));
    return build > newest ? { name: `Windows build ${build}`, supported: true } : { name: `Windows build ${build}`, supported: false, ended: null };
  }
  const ends = Date.parse(enterprise ? row.enterpriseEnds : row.homeProEnds);
  return { name: row.name, supported: !(ends <= now), ended: row[enterprise ? "enterpriseEnds" : "homeProEnds"] };
}

/** Normalizes an IPv4 address, including the zero-padded forms some tools print. */
export function normalizeIp(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.map(Number).join(".");
}

// Certificates Windows itself puts in the trusted list that Microsoft's update list doesn't carry.
const WINDOWS_OWN_ROOTS = new Set([
  "7F88CD7223F3C813818C994614A89C99FA3B5247", // Microsoft Authenticode(tm) Root Authority
  "245C97DF7514E7CF2DF8BE72AE957B9E04741E85", // Microsoft Timestamp Root
]);
// Microsoft's own development and test roots: Visual Studio and the Windows driver kit add these.
const MICROSOFT_DEV_ROOT = /^CN=Microsoft (ECC )?(Development|Testing) Root Certificate Authority \d{4},|^CN=Microsoft Test Root Authority,/;
// Names of real certificate authorities. A trusted certificate using one that isn't Microsoft's copy is a look-alike.
const CA_NAMES = /\b(DigiCert|Sectigo|Comodo|USERTrust|GlobalSign|ISRG|Let'?s Encrypt|Entrust|Go ?Daddy|Starfield|Amazon Root|Google Trust Services|GTS Root|IdenTrust|QuoVadis|Baltimore|VeriSign|Symantec|Thawte|GeoTrust|SSL\.com|SecureTrust|Trustwave|Certum|Buypass|Actalis|HARICA|D-TRUST|T-TeleSec|SwissSign|AffirmTrust|Certigna|Microsoft|Apple Root)\b/i;

const certName = (subject) => (String(subject || "").match(/CN=([^,]+)/) || String(subject || "").match(/OU=([^,]+)/) || [, String(subject || "")])[1].trim();
const listNames = (rs) => `${rs.slice(0, 3).map((r) => certName(r.subject)).join(", ")}${rs.length > 3 ? ` and ${rs.length - 3} more` : ""}`;

/**
 * The trusted certificate list, judged as a whole. Certificates on Microsoft's signed list, trusted for the
 * whole computer, are Windows' own and pass. Of the rest: a secret key on this computer, or a real authority's
 * name on a copy that isn't Microsoft's, is raised one by one; ones added for one account, ones off the list,
 * and weak or ended ones are each listed together. Ones the threat list already names are left to it.
 * listRead false means Microsoft's list couldn't be read, so nothing is judged by whether it's on it.
 * Returns [{ rule, extra }].
 */
export function rootStoreFindings(roots, { computer = "", listRead = true, threats = {}, now = Date.now() } = {}) {
  const out = [];
  const named = (r) => (threats.interceptionRoots || []).some((t) => matchAny(`${r.subject} ${r.issuer}`, t.match));
  const own = (r) => WINDOWS_OWN_ROOTS.has(String(r.thumb || "").toUpperCase()) || (computer && certName(r.subject).toLowerCase() === String(computer).toLowerCase());
  const rest = arr(roots).filter((r) => !(r.ms && !r.user) && !named(r) && !own(r));
  const dev = (r) => MICROSOFT_DEV_ROOT.test(String(r.subject || ""));
  const ended = (r) => Number.isFinite(Date.parse(r.until)) && Date.parse(r.until) < now;
  const done = new Set();
  // A certificate named only for a computer (CN=DESKTOP-1A2B3C), as Windows and remote management tools make for
  // a machine itself, isn't what reads web traffic: it's listed with the others, not raised.
  const machine = (r) => /^CN=[A-Za-z0-9-]{1,15}$/.test(String(r.subject || "").trim());
  for (const r of rest) {
    if (!r.key || dev(r) || machine(r)) continue;
    done.add(r.thumb);
    out.push({ rule: "rootKey", extra: { target: certName(r.subject), title: `A trusted certificate's secret key is on this computer: ${certName(r.subject)}` } });
  }
  for (const r of rest) {
    if (!listRead || done.has(r.thumb) || dev(r) || r.ms || ended(r) || !CA_NAMES.test(certName(r.subject))) continue;
    done.add(r.thumb);
    out.push({ rule: "rootLookalike", extra: { target: certName(r.subject), title: `A trusted certificate uses a real authority's name but isn't Microsoft's copy: ${certName(r.subject)}` } });
  }
  const weak = !listRead ? [] : rest.filter((r) => !done.has(r.thumb) && !r.ms && !dev(r) && (ended(r) || /md5|sha1/i.test(r.sig || "") || (/^RSA$/i.test(r.alg || "") && Number(r.bits) > 0 && Number(r.bits) < 2048)));
  weak.forEach((r) => done.add(r.thumb));
  const user = rest.filter((r) => !done.has(r.thumb) && r.user && !r.ms && !dev(r));
  user.forEach((r) => done.add(r.thumb));
  const unlisted = !listRead ? [] : rest.filter((r) => !done.has(r.thumb) && !r.ms && !dev(r));
  if (user.length) out.push({ rule: "rootUser", extra: { target: "Trusted certificates", title: `${user.length === 1 ? "A trusted certificate was" : `${user.length} trusted certificates were`} added for your account only: ${listNames(user)}` } });
  if (weak.length) out.push({ rule: "rootWeak", extra: { target: "Trusted certificates", title: `${weak.length === 1 ? "A trusted certificate is" : `${weak.length} trusted certificates are`} weak or past their end date: ${listNames(weak)}` } });
  if (unlisted.length) out.push({ rule: "rootUnlisted", extra: { target: "Trusted certificates", title: `${unlisted.length === 1 ? "A trusted certificate isn't" : `${unlisted.length} trusted certificates aren't`} on Microsoft's list: ${listNames(unlisted)}` } });
  return out;
}

/** Failed sign-ins from one address in a day that count as someone guessing passwords, not someone mistyping. */
export const SIGNIN_BURST = 20;

const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;

/** Who answers this computer's name lookups: a known resolver, the router (and so the provider), or someone else. */
export function resolverKind(ip, resolvers) {
  const n = normalizeIp(ip);
  if (!n) return { kind: "unknown", name: String(ip) };
  const known = resolvers.find((r) => r.ips.includes(n));
  if (known) return { kind: known.kind, name: known.name };
  if (PRIVATE_IP.test(n)) return { kind: "local", name: n };
  return { kind: "other", name: n };
}

// ---------- judgments ----------

function make(rule, extra = {}) {
  return { area: "pc", primitive: "setting", internetFacing: false, ...rule, ...extra };
}

const R = {
  diskOff: { ruleId: "bw-disk-off", algorithm: "Drive encryption", risk: "exposed", severity: "high", waysIn: ["seizure"], title: "This computer's drive isn't encrypted", fix: "Anyone who takes this computer can read everything on it, even without your password. Turn on encryption: Settings > Privacy & security > Device encryption. If that page isn't there, search the Start menu for \"Manage BitLocker\" and turn BitLocker on (Windows Pro). Save the recovery key somewhere safe that isn't this computer." },
  diskWaiting: { ruleId: "bw-disk-waiting", algorithm: "Drive encryption", risk: "exposed", severity: "high", waysIn: ["seizure"], title: "Drive encryption is set up but not switched on", fix: "Windows has prepared encryption but is waiting for the recovery key to be saved, so the drive can still be read. Open Settings > Privacy & security > Device encryption, or search for \"Manage BitLocker\", and finish turning it on. Windows offers to keep the recovery key in your Microsoft account; that's convenient, but Microsoft can be ordered to hand it over. Printing it or saving it to a USB stick you keep safe avoids that." },
  diskSuspended: { ruleId: "bw-disk-suspended", algorithm: "Drive encryption", risk: "exposed", severity: "high", waysIn: ["seizure"], title: "Drive encryption is paused", fix: "BitLocker is suspended, so the drive opens without its usual protection. Search the Start menu for \"Manage BitLocker\" and choose Resume protection." },
  diskBusy: { ruleId: "bw-disk-busy", algorithm: "Drive encryption", risk: "check", severity: "low", waysIn: ["seizure"], title: "The drive is part way through encrypting or decrypting", fix: "Let it finish with the computer plugged in, then run Breakwater again." },
  firewallOff: { ruleId: "bw-firewall-off", algorithm: "Firewall", risk: "exposed", severity: "high", waysIn: ["network"], title: "Windows Firewall is off", fix: "Open Windows Security > Firewall & network protection and turn the firewall on for every network type." },
  unsupported: { ruleId: "bw-os-unsupported", algorithm: "Windows updates", risk: "exposed", severity: "critical", waysIn: ["spyware", "break-in"], title: "This version of Windows no longer gets security fixes", fix: "Open Settings > Windows Update and install the newest version of Windows 11 it offers. If this computer can't run Windows 11, it's time to plan a replacement, or to move it to a system that still gets updates, such as Linux Mint." },
  updatesStale: { ruleId: "bw-updates-stale", algorithm: "Windows updates", waysIn: ["spyware", "break-in"], title: "Windows hasn't installed security updates recently", fix: "Open Settings > Windows Update, press Check for updates, and install everything it finds. Restart when it asks." },
  reboot: { ruleId: "bw-reboot-pending", algorithm: "Windows updates", risk: "check", severity: "low", waysIn: ["break-in"], title: "Updates are waiting for a restart", fix: "Restart the computer so the updates it already downloaded take effect." },
  avOff: { ruleId: "bw-av-off", algorithm: "Virus protection", risk: "exposed", severity: "critical", waysIn: ["spyware"], title: "No virus protection is running", fix: "Open Windows Security > Virus & threat protection and turn on Real-time protection. If you use another antivirus, open it and make sure it's on and up to date." },
  avStale: { ruleId: "bw-av-stale", algorithm: "Virus protection", risk: "hardening", severity: "medium", waysIn: ["spyware"], title: "Virus protection hasn't updated in over a week", fix: "Open Windows Security > Virus & threat protection > Protection updates and press Check for updates." },
  tamper: { ruleId: "bw-av-tamper", algorithm: "Virus protection", risk: "hardening", severity: "high", waysIn: ["spyware"], title: "Tamper protection is off", fix: "Tamper protection stops harmful software from switching your virus protection off. Turn it on in Windows Security > Virus & threat protection > Manage settings." },
  rdpOutside: { ruleId: "bw-rdp-signin-outside", algorithm: "Remote Desktop", risk: "exposed", severity: "high", waysIn: ["break-in"], fix: "Someone signed in to this computer with Remote Desktop from an address on the open internet, not from your home network or a VPN. If that was you or someone you trust, it's fine, but Remote Desktop open to the internet is one of the most attacked doors there is: reach it through a VPN instead. If it wasn't you, change this account's password from another device and use the I think I've been hacked walk-through." },
  signinBurst: { ruleId: "bw-signin-burst", algorithm: "Sign-in attempts", risk: "exposed", severity: "high", waysIn: ["break-in"], fix: "Something has been trying password after password to sign in to this computer from another device. Make sure the account has a long password, turn on Network Level Authentication for Remote Desktop, and don't leave Remote Desktop open to the internet: reach it through a VPN instead." },
  rdp: { ruleId: "bw-rdp-on", algorithm: "Remote Desktop", waysIn: ["break-in"], title: "Remote Desktop is turned on", fix: "If you don't connect to this computer from somewhere else, turn it off: Settings > System > Remote Desktop. If you do use it, leave \"Require devices to use Network Level Authentication\" on, and reach it through a VPN rather than from the open internet." },
  remoteAssist: { ruleId: "bw-remote-assistance", algorithm: "Remote Assistance", risk: "check", severity: "low", waysIn: ["phishing"], title: "Remote Assistance invitations are allowed", fix: "Scammers who phone pretending to be tech support use this. Unless someone you know helps you this way, search the Start menu for \"Allow Remote Assistance invitations\" and untick it." },
  smb1: { ruleId: "bw-smb1", algorithm: "Old file sharing (SMB1)", risk: "hardening", severity: "high", waysIn: ["break-in"], title: "Old file sharing (SMB1) is switched on", fix: "SMB1 is how the WannaCry outbreak spread. Search the Start menu for \"Turn Windows features on or off\", untick \"SMB 1.0/CIFS File Sharing Support\", and restart. Very old network drives may need it; if one stops working, replace or update it rather than turning SMB1 back on." },
  uacOff: { ruleId: "bw-uac-off", algorithm: "User Account Control", risk: "exposed", severity: "high", waysIn: ["spyware"], title: "User Account Control is off", fix: "Programs can change Windows without asking you. Search the Start menu for \"Change User Account Control settings\" and move the slider back to the default, one step below the top, then restart." },
  uacQuiet: { ruleId: "bw-uac-quiet", algorithm: "User Account Control", risk: "hardening", severity: "medium", waysIn: ["spyware"], title: "Windows never asks before programs make changes", fix: "Search the Start menu for \"Change User Account Control settings\" and move the slider up to the default, one step below the top." },
  wake: { ruleId: "bw-wake-no-password", algorithm: "Lock screen", risk: "hardening", severity: "medium", waysIn: ["seizure"], title: "The computer doesn't ask for your password when it wakes up", fix: "Open Settings > Accounts > Sign-in options and set \"If you've been away, when should Windows require you to sign in again?\" to \"When PC wakes up from sleep\"." },
  remoteTool: { ruleId: "bw-remote-tool", algorithm: "Remote-control software", waysIn: ["spyware", "phishing"], fix: "Remote-control programs let someone else see and use this computer. If you or someone you trust put it there and still use it, that's fine. If not, uninstall it from Settings > Apps > Installed apps. Never install one because a caller or a pop-up asks you to: that is the most common tech-support scam." },
  listening: { ruleId: "bw-listening", algorithm: "Open port on this computer", risk: "hardening", severity: "medium", waysIn: ["break-in"], fix: "Other devices on your network can connect to this. If you don't know what it is or don't need it, uninstall the program or stop it from starting, and make sure Windows Firewall is on." },
  listenUnsigned: { ruleId: "bw-listen-unsigned", algorithm: "Open port on this computer", risk: "hardening", severity: "high", waysIn: ["break-in", "spyware"], fix: "A program with no publisher's signature, running from a folder any program can write to, is waiting for other devices to connect to it. That's how many back doors work. If you don't know what it is, turn off this computer's Wi-Fi, then use \"Think you've been hacked?\" in Breakwater, or run a full scan in Windows Security." },
  outboundUnsigned: { ruleId: "bw-outbound-unsigned", algorithm: "Outgoing connection", risk: "hardening", severity: "high", waysIn: ["spyware"], fix: "A program with no publisher's signature, running from a folder any program can write to, is talking to a computer on the internet. Spyware works this way. If you don't know what it is, run a full scan in Windows Security, and use \"Think you've been hacked?\" in Breakwater." },
  attackPort: { ruleId: "bw-outbound-attack-port", algorithm: "Outgoing connection", risk: "exposed", severity: "high", waysIn: ["spyware", "break-in"], fix: "This computer is connected to the internet on a port that attack tools and old remote-control malware use, and that ordinary programs rarely do. Turn off this computer's Wi-Fi, then use \"Think you've been hacked?\" in Breakwater." },
  fwOpen: { ruleId: "bw-fw-open-rule", algorithm: "Firewall rule", risk: "hardening", severity: "medium", waysIn: ["break-in", "network"], fix: "This firewall rule lets any program on this computer accept connections, not just one program, so it opens a hole a harmful program could use. If you don't know why it's there, search the Start menu for \"Windows Defender Firewall with Advanced Security\", open Inbound Rules, find it by name and turn it off." },
  fwUserApp: { ruleId: "bw-fw-user-app", algorithm: "Firewall rule", risk: "hardening", severity: "medium", waysIn: ["break-in", "spyware"], fix: "The firewall lets this program accept connections, and it runs from a folder any program can write to, such as Downloads or Temp. If you don't use it, search the Start menu for \"Windows Defender Firewall with Advanced Security\", open Inbound Rules, find it by name and turn it off." },
  rootBad: { ruleId: "bw-root-intercept", algorithm: "Trusted certificate", risk: "exposed", severity: "high", waysIn: ["spyware", "network"], fix: "A certificate added to this computer lets a program read your secure web traffic, including passwords and banking. Uninstall the program that added it. If you don't recognize it, search the Start menu for \"Manage user certificates\" and \"Manage computer certificates\", find it under Trusted Root Certification Authorities, and delete it." },
  rootDebug: { ruleId: "bw-root-debug", algorithm: "Trusted certificate", risk: "hardening", severity: "medium", waysIn: ["network"], fix: "This comes from a developer tool that inspects web traffic. If you no longer use it, remove its certificate from the tool's own settings, or from \"Manage user certificates\" under Trusted Root Certification Authorities." },
  rootKey: { ruleId: "bw-root-private-key", algorithm: "Trusted certificate", risk: "exposed", severity: "high", waysIn: ["spyware", "network"], fix: "A trusted certificate whose secret key sits on this computer lets any program that can read that key make convincing fake copies of any website, and read your secure traffic. That's how Superfish worked. Developer tools do this on purpose; if you don't use one, search the Start menu for \"Manage computer certificates\" (and \"Manage user certificates\"), find it under Trusted Root Certification Authorities, and delete it." },
  rootLookalike: { ruleId: "bw-root-lookalike", algorithm: "Trusted certificate", risk: "exposed", severity: "high", waysIn: ["spyware", "network"], fix: "It carries the name of a real certificate authority, but it isn't the copy on Microsoft's list. Fake copies of real names are how programs that read secure traffic hide. Unless your workplace added it, search the Start menu for \"Manage computer certificates\" and \"Manage user certificates\", find it under Trusted Root Certification Authorities, and delete it." },
  rootUser: { ruleId: "bw-root-user-added", algorithm: "Trusted certificate", risk: "check", severity: "medium", waysIn: ["spyware", "network"], fix: "These were added for your account only, by a program or by hand, not by Windows. Developer tools, some VPNs and work setups do this. If you don't know one, search the Start menu for \"Manage user certificates\", find it under Trusted Root Certification Authorities, and delete it." },
  rootUnlisted: { ruleId: "bw-root-unlisted", algorithm: "Trusted certificate", risk: "check", severity: "low", waysIn: ["network"], fix: "Windows trusts these, but they aren't on Microsoft's current list. Programs, work setups and older Windows installs add them. If you don't know one, search the Start menu for \"Manage computer certificates\", find it under Trusted Root Certification Authorities, and delete it." },
  rootWeak: { ruleId: "bw-root-weak", algorithm: "Trusted certificate", risk: "hardening", severity: "medium", waysIn: ["network"], fix: "A trusted certificate with a short key, or an old one that has ended, is easier to fake or no longer looked after by anyone. If you don't need it, search the Start menu for \"Manage computer certificates\" (and \"Manage user certificates\"), find it under Trusted Root Certification Authorities, and delete it." },
  rootAv: { ruleId: "bw-root-antivirus", algorithm: "Trusted certificate", risk: "check", severity: "low", waysIn: ["network"], fix: "Your antivirus reads secure web pages to scan them. That's how it's designed, but it also weakens the protection the page itself gives. Most of these products let you turn off HTTPS or web scanning in their settings; your browser and Windows already block most dangerous pages." },
  wifiOpen: { ruleId: "bw-wifi-open", algorithm: "Wi-Fi security", waysIn: ["network"], title: "You're on a Wi-Fi network with no password", fix: "Anyone nearby can see what this computer sends that isn't encrypted, and can set up a fake copy of the network. Use a VPN on networks like this. If it's your own network, set a WPA2 or WPA3 password on the router." },
  wifiWeak: { ruleId: "bw-wifi-weak", algorithm: "Wi-Fi security", risk: "hardening", severity: "high", waysIn: ["network"], fix: "This kind of Wi-Fi security can be broken in minutes. If it's your network, change the router's Wi-Fi security to WPA2 (AES) or WPA3. If it isn't, use a VPN while you're on it." },
  wifiAuto: { ruleId: "bw-wifi-autojoin-open", algorithm: "Wi-Fi security", risk: "hardening", severity: "medium", waysIn: ["network"], fix: "Anyone can create a network with the same name, and this computer will join it without asking. Open Settings > Network & internet > Wi-Fi > Manage known networks, choose it, and turn off Connect automatically, or press Forget." },
  openPrivate: { ruleId: "bw-open-wifi-private", algorithm: "Network type", risk: "hardening", severity: "medium", waysIn: ["network"], title: "An open Wi-Fi network is set as a private network", fix: "Private lets other devices on the network find this computer and its shared files. Open Settings > Network & internet > Wi-Fi, choose this network and set it to Public." },
  noVpn: { ruleId: "bw-vpn-none", algorithm: "VPN", risk: "check", severity: "low", waysIn: ["provider-orders", "metadata", "network"], title: "There's no VPN on this computer", fix: "Your internet provider can see every site you visit, and on public Wi-Fi so can the people around you. A VPN hides that. Mullvad VPN is the one we recommend: no account, no email, a flat price, and an audited no-logs record. Use it on public Wi-Fi at the very least." },
  vpnLeak: { ruleId: "bw-vpn-dns-leak", algorithm: "VPN", risk: "hardening", severity: "medium", waysIn: ["provider-orders", "metadata"], fix: "The VPN is connected, but this computer still looks up site names through your router or provider, so they can still see which sites you visit. Turn on the VPN app's DNS leak protection (Mullvad calls it \"Use custom DNS\" off and \"Lockdown mode\" on), then reconnect." },
  dnsIsp: { ruleId: "bw-dns-provider", algorithm: "DNS", risk: "check", severity: "low", waysIn: ["provider-orders", "metadata"], title: "Your internet provider can see every site you look up", fix: "Every site name you visit is looked up through your router, usually by your internet provider, who can keep and share that list. A VPN covers this. Without one, turn on DNS over HTTPS in your browser (Firefox: Settings > Privacy & Security > DNS over HTTPS > Max Protection), or set Windows to use Quad9 or Mullvad DNS with encryption." },
  adId: { ruleId: "bw-ad-id", algorithm: "Tracking settings", risk: "hardening", severity: "low", waysIn: ["tracking"], title: "Apps can use your advertising ID to follow you", fix: "Open Settings > Privacy & security > General and turn off \"Let apps show me personalized ads by using my advertising ID\"." },
  diag: { ruleId: "bw-diag-optional", algorithm: "Tracking settings", risk: "check", severity: "low", waysIn: ["tracking", "provider-orders"], title: "Windows sends Microsoft optional diagnostic data", fix: "Open Settings > Privacy & security > Diagnostics & feedback and turn off \"Send optional diagnostic data\"." },
  tailored: { ruleId: "bw-tailored", algorithm: "Tracking settings", risk: "check", severity: "low", waysIn: ["tracking"], title: "Microsoft uses your diagnostic data to tailor ads and tips", fix: "Open Settings > Privacy & security > Diagnostics & feedback > Tailored experiences and turn it off." },
  location: { ruleId: "bw-location", algorithm: "Tracking settings", risk: "check", severity: "low", waysIn: ["tracking", "metadata"], title: "Location is on for this computer", fix: "If you don't use maps or weather on this computer, turn location off in Settings > Privacy & security > Location. If you do, check the list there and turn it off for apps that don't need it." },
  recall: { ruleId: "bw-recall", algorithm: "Recall snapshots", risk: "hardening", severity: "medium", waysIn: ["seizure", "spyware"], title: "Recall is saving pictures of your screen", fix: "Recall keeps a searchable history of everything shown on screen, including messages and passwords that were visible. Anyone who gets into your account, or takes the computer, can search it. Turn it off in Settings > Privacy & security > Recall & snapshots, and press Delete snapshots." },
};

// Ports Windows itself listens on in normal use; they aren't worth a finding.
const WINDOWS_PORTS = new Set([135, 139, 445, 5040, 5357, 7680, 49664, 49665, 49666, 49667, 49668, 49669, 49670]);
// Ports that attack tools and old remote-control malware connect out on; ordinary programs rarely use them.
const ATTACK_PORTS = { 4444: "attack tools", 31337: "old back doors", 6666: "old remote-control malware", 6667: "old remote-control malware", 1337: "attack tools" };
const USER_FOLDER = /\\(appdata|temp|users\\public|programdata|downloads)\\/i;
const NOT_PUBLIC_IP = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|22[4-9]\.|23\d\.|::1?$|fe80:|f[cd][0-9a-f]{2}:)/i;
const RISKY_LOCAL_PORTS = { 21: "FTP", 22: "SSH", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC", 5901: "VNC", 5938: "TeamViewer", 6379: "Redis", 7070: "AnyDesk", 8040: "ScreenConnect", 9200: "Elasticsearch", 27017: "MongoDB", 2375: "Docker API" };

/**
 * Turns the read into findings. Pure.
 * Returns { findings, good: [plain sentences], checked: [what was read], skipped: [{ target, reason }], context }.
 * context carries what the browser and home-network checks need (VPN up, DNS kind).
 */
export function windowsFindings(facts, threats, now = Date.now(), { selfPath = "" } = {}) {
  const findings = [], good = [], checked = [], skipped = [];
  const add = (rule, extra = {}) => findings.push(make(rule, { target: "This computer", ...extra }));
  if (!facts) return { findings, good, checked, skipped: [{ target: "This computer", reason: "Windows didn't answer the settings read" }], context: {} };

  // 1. Drive encryption
  const disk = bitlockerState(facts.bitlocker);
  const other = otherEncryption(facts.diskTools);
  const vc = veracryptPresence(facts);
  checked.push("Drive encryption");
  if (other && disk !== "on") good.push(`${other} is set up to encrypt the Windows drive, so a lost or taken computer can't simply be read.`);
  else if (disk === "off" && vc.installed) add(R.diskOff, { variant: "veracrypt", title: "VeraCrypt is installed, but the Windows drive isn't encrypted", fix: "Anyone who takes this computer can read everything on it, even without your password. In VeraCrypt, open System > Encrypt System Partition/Drive and follow the steps. Make the rescue disk it asks for and keep it somewhere safe that isn't this computer. Or use Windows' own encryption: Settings > Privacy & security > Device encryption, or BitLocker on Windows Pro." });
  else if (disk === "off") add(R.diskOff);
  else if (disk === "waiting") add(R.diskWaiting);
  else if (disk === "suspended") add(R.diskSuspended);
  else if (disk === "encrypting" || disk === "decrypting") add(R.diskBusy);
  else if (disk === "on") good.push("The drive is encrypted, so a lost or taken computer can't simply be read.");
  // Home editions without Device encryption often give no answer at all. Nothing there can encrypt the
  // drive but Device encryption, which does answer when it's on, so no answer there means no encryption.
  else if (!other && /^core/i.test(facts.os?.edition || "")) add(R.diskOff, { variant: "home-unknown", title: "This computer's drive doesn't look encrypted" });
  else skipped.push({ target: "Drive encryption", reason: "Windows didn't say whether the drive is encrypted" });
  // Which Windows page turns encryption on: Home editions have Device encryption, the others BitLocker.
  for (const f of findings) if (/^bw-disk-/.test(f.ruleId)) f.home = /^core/i.test(facts.os?.edition || "");

  // 2. Firewall and network type
  const fw = firewallStates(facts);
  const thirdFw = arr(facts.firewallProducts).filter((p) => !/windows/i.test(p.name) && productState(p.state).on);
  const off = Object.entries(fw).filter(([, on]) => on === false).map(([n]) => n);
  if (Object.keys(fw).length) checked.push("Firewall");
  if (off.length && !thirdFw.length) add(R.firewallOff, { title: off.length === Object.keys(fw).length ? R.firewallOff.title : `Windows Firewall is off for ${off.join(" and ")} networks`, severity: off.includes("public") ? "high" : "medium" });
  else if (Object.keys(fw).length) good.push(thirdFw.length && off.length ? `${thirdFw[0].name} is guarding this computer's network connections.` : "The firewall is on.");

  // 3. Updates and virus protection
  const sup = windowsSupport(facts.os, threats.windowsSupport || [], now);
  if (sup) {
    checked.push("Windows version");
    if (!sup.supported) add(R.unsupported, { target: sup.name, title: `${sup.name} no longer gets security fixes` });
  }
  const last = lastOsUpdate(facts.updates);
  if (last) {
    checked.push("Windows updates");
    const days = Math.floor((now - last) / DAY);
    if (days > 90) add(R.updatesStale, { risk: "exposed", severity: "high", title: `Windows hasn't installed a security update in ${days} days` });
    else if (days > 45) add(R.updatesStale, { risk: "hardening", severity: "medium", title: `Windows hasn't installed a security update in ${days} days` });
    else if (sup?.supported !== false) good.push("Windows is up to date with security fixes.");
  } else skipped.push({ target: "Windows updates", reason: "the update history couldn't be read" });
  if (facts.updates?.rebootPending === true) add(R.reboot);

  const others = arr(facts.av).filter((a) => a?.name && !/defender/i.test(a.name));
  const otherOn = others.filter((a) => productState(a.state).on);
  const d = facts.defender;
  if (d || others.length) checked.push("Virus protection");
  const defenderOn = Boolean(d && d.antivirus && d.realtime);
  if (d || others.length) {
    if (!defenderOn && !otherOn.length) add(R.avOff);
    else {
      good.push(`Virus protection is on${otherOn.length && !defenderOn ? ` (${otherOn[0].name})` : ""}.`);
      if (defenderOn && d.sigAgeDays > 7) add(R.avStale);
      for (const a of otherOn) if (productState(a.state).current === false) add(R.avStale, { target: a.name, title: `${a.name} hasn't updated recently` });
      if (defenderOn && d.tamper === false) add(R.tamper);
    }
  }

  // 4. Ways into this computer
  checked.push("Remote access settings");
  if (Number(facts.rdp?.deny) === 0) add(R.rdp, { risk: Number(facts.rdp?.nla) === 0 ? "exposed" : "hardening", severity: Number(facts.rdp?.nla) === 0 ? "high" : "medium", title: Number(facts.rdp?.nla) === 0 ? "Remote Desktop is on and doesn't ask who you are before connecting" : R.rdp.title });
  // Having Remote Desktop on is a setting. A sign-in from the open internet, or a run of failed sign-ins from
  // another device, is what's worth raising.
  const outside = [...new Set(arr(facts.rdpSignIns).map((s) => String(s.from || "")).filter(isPublic))];
  if (outside.length) add(R.rdpOutside, { target: outside[0], title: `Someone signed in with Remote Desktop from outside your home network: ${outside.slice(0, 3).join(", ")}` });
  const fails = arr(facts.failedSignIns?.from).filter((x) => x.ip && x.ip !== "127.0.0.1" && x.ip !== "::1" && Number(x.count) >= SIGNIN_BURST);
  if (fails.length) add(R.signinBurst, { target: fails[0].ip, title: `${fails.reduce((n, x) => n + Number(x.count), 0)} failed sign-ins to this computer in a day, from ${fails.map((x) => x.ip).slice(0, 3).join(", ")}` });
  if (Number(facts.remoteAssistance) === 1) add(R.remoteAssist);
  if (facts.smb1 && (/running/i.test(facts.smb1.client) || /running/i.test(facts.smb1.server))) add(R.smb1);
  if (Number(facts.uac?.lua) === 0) add(R.uacOff);
  else if (Number(facts.uac?.consent) === 0) add(R.uacQuiet);
  const wake = parseWakeLock(facts.wakeLock);
  if (wake && (wake.ac === false || wake.dc === false)) add(R.wake);

  const apps = arr(facts.apps).map(String);
  const procs = arr(facts.processes);
  const procName = new Map(procs.map((p) => [p.pid, String(p.name)]));
  for (const tool of threats.remoteTools || []) {
    const installed = apps.find((a) => matchAny(a, tool.match));
    const running = procs.find((p) => matchAny(p.name, tool.match));
    if (installed || running) add(R.remoteTool, { target: tool.name, risk: running ? "hardening" : "check", severity: running ? "medium" : "low", title: running ? `${tool.name} is running: it lets someone else control this computer` : `${tool.name} is installed: it lets someone else control this computer` });
  }
  const seenPorts = new Set();
  for (const l of arr(facts.listening)) {
    if (!l || WINDOWS_PORTS.has(l.port) || seenPorts.has(l.port)) continue;
    if (/^(127\.|::1$)/.test(l.addr)) continue;
    const name = RISKY_LOCAL_PORTS[l.port];
    if (!name) continue;
    if (l.port === 5938 || l.port === 7070 || l.port === 8040) continue; // already named by the remote-tool check
    seenPorts.add(l.port);
    const proc = procName.get(l.pid);
    add(R.listening, { target: `port ${l.port}${proc ? ` (${proc})` : ""}`, title: `This computer accepts ${name} connections from other devices` });
  }
  for (const f of netProgramFindings(facts, selfPath)) add(f.rule, f.extra);
  if (Array.isArray(facts.listenUdp) || Array.isArray(facts.outbound)) checked.push("Programs using the network");
  for (const f of firewallRuleFindings(facts.fwRules)) add(f.rule, f.extra);
  if (Array.isArray(facts.fwRules)) checked.push("Firewall rules");

  for (const c of arr(facts.roots)) {
    const text = `${c.subject} ${c.issuer}`;
    const hit = (threats.interceptionRoots || []).find((r) => matchAny(text, r.match));
    if (!hit || findings.some((f) => f.target === hit.name)) continue;
    const rule = hit.kind === "antivirus" ? R.rootAv : hit.kind === "debug" ? R.rootDebug : R.rootBad;
    add(rule, { target: hit.name, title: hit.kind === "antivirus" ? `${hit.name} reads your secure web traffic` : hit.kind === "debug" ? `${hit.name} can read this computer's secure web traffic` : `${hit.name} is trusted to read your secure web traffic` });
  }
  for (const f of rootStoreFindings(facts.roots, { computer: facts.computer, listRead: Number(facts.msRootList) > 100, threats, now })) add(R[f.rule], f.extra);
  if (arr(facts.roots).length) checked.push("Trusted certificates");

  // 5. Wi-Fi
  const vpn = vpnState(facts, threats);
  const wifi = parseWlanInterface(facts.wlan);
  if (wifi?.blocked) skipped.push({ target: "Wi-Fi", reason: "Windows only shares Wi-Fi details with apps when Location is on (Settings > Privacy & security > Location)" });
  else if (wifi) {
    checked.push("Wi-Fi security");
    const label = wifi.ssid ? `Wi-Fi "${wifi.ssid}"` : "Wi-Fi";
    if (wifi.auth === "open") add(R.wifiOpen, { target: label, risk: vpn.up ? "hardening" : "exposed", severity: vpn.up ? "medium" : "high" });
    else if (wifi.auth === "wep" || wifi.auth === "wpa" || /tkip/i.test(wifi.cipher)) add(R.wifiWeak, { target: label, title: `This Wi-Fi network uses ${wifi.auth === "wep" ? "WEP" : "old WPA"} security` });
    else if (wifi.auth === "wpa3") good.push("Your Wi-Fi uses WPA3, the newest Wi-Fi security.");
    else if (wifi.auth === "wpa2" || wifi.auth === "wpa2/wpa3") good.push("Your Wi-Fi has a password and modern security.");
    if (wifi.auth === "open") {
      const adapter = arr(facts.adapters).find((a) => /wi-?fi|wireless|wlan|802\.11/i.test(`${a.name} ${a.desc}`) && /up/i.test(a.status));
      const prof = adapter && arr(facts.profiles).find((p) => p.index === adapter.index);
      if (prof && /private/i.test(prof.category)) add(R.openPrivate, { target: label });
    }
  }
  for (const p of arr(facts.wlanProfiles).map((x) => parseWlanProfile(x.name, x.text))) {
    if (p.auth === "open" && p.auto) add(R.wifiAuto, { target: `Wi-Fi "${p.name}"`, title: `This computer joins the open network "${p.name}" automatically` });
  }

  // 6. DNS and VPN
  const dnsKinds = dnsState(facts, threats, vpn);
  if (vpn.installed.length || vpn.up) checked.push("VPN");
  if (vpn.up && dnsKinds.leak) add(R.vpnLeak, { target: vpn.up, title: `Site lookups may be going around ${vpn.up}` });
  else if (vpn.up) good.push(`${vpn.up} is connected.`);
  else if (!vpn.installed.length) add(R.noVpn);
  else good.push(`${vpn.installed[0]} is installed. Connect it whenever you're on Wi-Fi you don't control.`);
  if (!vpn.up && dnsKinds.main === "local") add(R.dnsIsp);
  else if (dnsKinds.main === "privacy" || dnsKinds.main === "filtering") good.push(`Site lookups go to ${dnsKinds.name}, not your internet provider.`);
  if (arr(facts.dns).length) checked.push("DNS");

  // 8. Tracking settings
  const pv = facts.privacy || {};
  checked.push("Tracking settings");
  if (Number(pv.adId) === 1) add(R.adId);
  const diag = pv.diagPolicy ?? pv.diag;
  if (Number(diag) === 3) add(R.diag);
  if (Number(pv.tailored) === 1) add(R.tailored);
  if (/^allow$/i.test(pv.location) && !/^deny$/i.test(pv.locationUser)) add(R.location);
  if (pv.recallSnapshots === true && Number(pv.recallPolicy) !== 1) add(R.recall);

  return { findings, good, checked, skipped, context: { diskRead: { raw: facts.bitlocker == null || facts.bitlocker === "" ? "none" : String(facts.bitlocker), home: /^core/i.test(facts.os?.edition || ""), veracrypt: vc.signs }, vpnUp: vpn.up, vpnInstalled: vpn.installed, dns: dnsKinds.main, defaultBrowserProgId: pickDefaultBrowser(facts), defaultBrowserReads: facts.defaultBrowserReads || null, isAdmin: facts.isAdmin === true } };
}

/** Which VPNs are installed, and which one (if any) is connected right now. */
export function vpnState(facts, threats) {
  const apps = arr(facts.apps).map(String);
  const consumer = (threats.vpns || []).filter((v) => v.privacy !== "work" && v.privacy !== "private-network");
  const installed = consumer.filter((v) => apps.some((a) => matchAny(a, v.match))).map((v) => v.name);
  let up = null;
  for (const a of arr(facts.adapters)) {
    if (!/^up$/i.test(a.status)) continue;
    const text = low(`${a.name} ${a.desc}`);
    const v = consumer.find((x) => (x.adapters || []).some((s) => text.includes(s)));
    if (v) { up = v.name; break; }
  }
  return { installed, up };
}

/** What answers this computer's lookups, and whether a connected VPN is being bypassed. */
export function dnsState(facts, threats, vpn) {
  const entries = arr(facts.dns);
  const routes = arr(facts.routes).sort((a, b) => a.metric - b.metric);
  const vpnIdx = new Set(arr(facts.adapters).filter((a) => vpn.up && (threats.vpns || []).find((v) => v.name === vpn.up)?.adapters.some((s) => low(`${a.name} ${a.desc}`).includes(s))).map((a) => a.index));
  const primaryIdx = routes.find((r) => !vpnIdx.has(r.index))?.index ?? entries[0]?.index;
  const primary = entries.find((e) => e.index === primaryIdx) || entries.find((e) => !vpnIdx.has(e.index));
  const first = arr(primary?.servers)[0];
  const k = first ? resolverKind(first, threats.resolvers || []) : { kind: "unknown", name: "" };
  const vpnHasDns = entries.some((e) => vpnIdx.has(e.index) && arr(e.servers).length);
  const leak = Boolean(vpn.up && vpnIdx.size && !vpnHasDns && k.kind === "local");
  return { main: k.kind, name: k.name, leak };
}

const base = (p) => String(p || "").split(/[\\/]/).pop();

/**
 * Programs on this computer that take or make network connections, judged on what looks out of place:
 * an unsigned program in a folder anyone can write to, listening or talking to the internet, and any
 * connection out on a port attack tools use. Pure.
 */
export function netProgramFindings(facts, selfPath = "") {
  const out = [];
  const procs = new Map(arr(facts?.processes).map((p) => [p.pid, p]));
  const signed = new Map(arr(facts?.netProgs).map((n) => [String(n.path).toLowerCase(), n]));
  const self = String(selfPath || "").toLowerCase();
  const unsignedAt = (pid) => {
    const path = String(procs.get(pid)?.path || "");
    if (!path || !USER_FOLDER.test(path) || path.toLowerCase() === self) return null;
    const s = signed.get(path.toLowerCase());
    if (!s || /^valid$/i.test(s.status) || !s.status) return null;
    return { path, name: base(path), bad: /hashmismatch/i.test(s.status) };
  };
  const seen = new Set();
  for (const l of [...arr(facts?.listening), ...arr(facts?.listenUdp)]) {
    if (!l || /^(127\.|::1$)/.test(l.addr)) continue;
    const u = unsignedAt(l.pid);
    if (!u || seen.has(u.path)) continue;
    seen.add(u.path);
    out.push({ rule: R.listenUnsigned, extra: { target: `${u.name} (port ${l.port})`, title: `An unsigned program is waiting for connections: ${u.name}`, severity: "high" } });
  }
  const talked = new Set();
  for (const c of arr(facts?.outbound)) {
    if (!c || NOT_PUBLIC_IP.test(String(c.remote))) continue;
    const port = Number(c.port);
    if (ATTACK_PORTS[port] && !talked.has(`port:${port}`)) {
      talked.add(`port:${port}`);
      const p = procs.get(c.pid);
      out.push({ rule: R.attackPort, extra: { target: `${p?.name || "a program"} to port ${port}`, title: `A program is connected out on port ${port}, which ${ATTACK_PORTS[port]} use` } });
      continue;
    }
    const u = unsignedAt(c.pid);
    if (!u || seen.has(u.path) || talked.has(u.path)) continue;
    talked.add(u.path);
    out.push({ rule: R.outboundUnsigned, extra: { target: u.name, title: `An unsigned program is talking to the internet: ${u.name}`, severity: "medium" } });
  }
  return out;
}

/** One stored Windows Firewall rule ("v2.30|Action=Allow|Dir=In|...|") as fields. */
export function parseFirewallRule(text) {
  const r = {};
  for (const part of String(text || "").split("|")) {
    const i = part.indexOf("=");
    if (i < 1) continue;
    const k = part.slice(0, i), v = part.slice(i + 1);
    if (r[k] === undefined) r[k] = v; else r[k] += `,${v}`;
  }
  return r;
}

/** Inbound allow rules that let anything in from anywhere, or let in a program from a folder anyone can write to. Pure. */
export function firewallRuleFindings(rules) {
  const out = [], seen = new Set();
  for (const text of arr(rules)) {
    const r = parseFirewallRule(text);
    if (r.Action !== "Allow" || r.Dir !== "In" || !/^true$/i.test(r.Active || "")) continue;
    const name = r.Name && !r.Name.startsWith("@") ? r.Name : "";
    if (r.App && USER_FOLDER.test(r.App) && /\\(temp|downloads|users\\public)\\/i.test(r.App)) {
      const n = base(r.App);
      if (seen.has(n.toLowerCase())) continue;
      seen.add(n.toLowerCase());
      out.push({ rule: R.fwUserApp, extra: { target: name || n, title: `The firewall lets in a program from ${/downloads/i.test(r.App) ? "Downloads" : /temp/i.test(r.App) ? "a temporary folder" : "a shared folder"}: ${n}` } });
      continue;
    }
    if (r.App || r.Svc || r.LPort || r.LPort2_10 || r.RA4 || r.RA6 || r.LA4 || r.LA6) continue;
    if (/^(1|58)$/.test(r.Protocol || "")) continue; // ping and other ICMP rules
    if (!name) continue; // Windows' own rules
    const profiles = String(r.Profile || "");
    if (profiles && !/public/i.test(profiles)) continue;
    if (seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    out.push({ rule: R.fwOpen, extra: { target: name, title: `A firewall rule lets anything in on public networks: ${name}` } });
  }
  return out;
}

/**
 * Is VeraCrypt really installed? Its program file alone isn't enough: an uninstall can leave the folder
 * behind, and a portable copy can't encrypt the Windows drive. It counts only when Windows also lists it
 * under installed apps. signs says what was seen, for the log.
 */
export function veracryptPresence(facts) {
  const t = facts?.diskTools || {};
  const listed = arr(facts?.apps).some((a) => /^veracrypt\b/i.test(String(a)));
  const signs = [t.veracrypt === true ? "program file" : null, listed ? "installed apps" : null, t.veracryptStart != null && t.veracryptStart !== "" ? "driver" : null].filter(Boolean);
  return { installed: t.veracrypt === true && listed, signs: signs.join(", ") || "none" };
}
