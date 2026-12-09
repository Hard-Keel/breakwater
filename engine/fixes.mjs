// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The way to each fix. Every finding that Windows has a page for gets a button that opens that exact
// page. A few safe changes that are easy to undo also get "Fix it for me": Breakwater makes the change
// only after the person presses it and reads what it does, and Windows shows its own prompt first for
// anything that needs an administrator. Nothing here runs by itself. Pure, apart from the scripts it
// writes for main.js to run.

/** How long a fix may take before Breakwater stops waiting for it. */
export const FIX_WAIT_MS = 120_307;

const SETTINGS = (uri, label) => ({ uri, label });
const PROGRAM = (exe, args, label) => ({ exe, args, label });

/** The Windows page for each kind of finding. A function gets the finding, for the few that depend on it. */
const OPEN_FOR = {
  "bw-disk-off": (f) => (f.variant === "veracrypt" ? { veracrypt: true, label: "Open VeraCrypt" } : diskPage(f)),
  "bw-disk-waiting": (f) => diskPage(f),
  "bw-disk-suspended": (f) => diskPage(f),
  "bw-disk-busy": (f) => diskPage(f),
  "bw-firewall-off": SETTINGS("windowsdefender://network", "Firewall settings"),
  "bw-updates-stale": SETTINGS("ms-settings:windowsupdate", "Windows Update"),
  "bw-reboot-pending": SETTINGS("ms-settings:windowsupdate", "Windows Update"),
  "bw-os-unsupported": SETTINGS("ms-settings:windowsupdate", "Windows Update"),
  "bw-av-off": SETTINGS("windowsdefender://threatsettings", "Virus protection settings"),
  "bw-av-tamper": SETTINGS("windowsdefender://threatsettings", "Virus protection settings"),
  "bw-av-stale": SETTINGS("windowsdefender://threat", "Virus protection updates"),
  "bw-def-behavior": SETTINGS("windowsdefender://threatsettings", "Virus protection settings"),
  "bw-def-cloud": SETTINGS("windowsdefender://threatsettings", "Virus protection settings"),
  "bw-def-pua": SETTINGS("windowsdefender://appbrowser", "App & browser control"),
  "bw-def-ransomware": SETTINGS("windowsdefender://ransomwareprotection", "Ransomware protection"),
  "bw-rdp-on": SETTINGS("ms-settings:remotedesktop", "Remote Desktop settings"),
  "bw-remote-assistance": PROGRAM("SystemPropertiesRemote.exe", [], "Remote settings"),
  "bw-remote-tool": SETTINGS("ms-settings:appsfeatures", "Installed apps"),
  "bw-smb1": PROGRAM("optionalfeatures.exe", [], "Windows features"),
  "bw-uac-off": PROGRAM("UserAccountControlSettings.exe", [], "User Account Control settings"),
  "bw-uac-quiet": PROGRAM("UserAccountControlSettings.exe", [], "User Account Control settings"),
  "bw-wake-no-password": SETTINGS("ms-settings:signinoptions", "Sign-in options"),
  "bw-wifi-open": SETTINGS("ms-settings:network-wifi", "Wi-Fi settings"),
  "bw-wifi-weak": SETTINGS("ms-settings:network-wifi", "Wi-Fi settings"),
  "bw-wifi-autojoin-open": SETTINGS("ms-settings:network-wifisettings", "Known Wi-Fi networks"),
  "bw-open-wifi-private": SETTINGS("ms-settings:network-wifi", "Wi-Fi settings"),
  "bw-ad-id": SETTINGS("ms-settings:privacy-general", "Privacy settings"),
  "bw-diag-optional": SETTINGS("ms-settings:privacy-feedback", "Diagnostics settings"),
  "bw-tailored": SETTINGS("ms-settings:privacy-feedback", "Diagnostics settings"),
  "bw-location": SETTINGS("ms-settings:privacy-location", "Location settings"),
  "bw-recall": SETTINGS("ms-settings:privacy-recall", "Recall settings"),
  "bw-root-intercept": PROGRAM("certmgr.msc", [], "Certificates"),
  "bw-root-debug": PROGRAM("certmgr.msc", [], "Certificates"),
  "bw-startup-unsigned": SETTINGS("ms-settings:startupapps", "Startup apps"),
  "bw-startup-tampered": SETTINGS("ms-settings:startupapps", "Startup apps"),
  "bw-keylogger-known": SETTINGS("ms-settings:startupapps", "Startup apps"),
};

/** Home editions turn encryption on in Settings; the others use the BitLocker page in Control Panel. */
function diskPage(f) {
  return f.home ? SETTINGS("ms-settings:deviceencryption", "Device encryption")
    : PROGRAM("control.exe", ["/name", "Microsoft.BitLockerDriveEncryption"], "BitLocker settings");
}

const HKLM_TS = "HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server";
const HKLM_RA = "HKLM:\\System\\CurrentControlSet\\Control\\Remote Assistance";
const HKLM_UAC = "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";

/**
 * The changes Breakwater can make itself. Each is one setting, easy to put back, and checked afterwards.
 * did: what the confirm says it changes. undo: where to put it back. admin: Windows asks first.
 * restart: the change takes effect after a restart. ps: the change. verify: true when it took.
 */
const FIXES = {
  "bw-firewall-off": { did: "turns Windows Firewall back on for every network type", undo: "Windows Security > Firewall & network protection", admin: true,
    ps: "Set-NetFirewallProfile -All -Enabled True", verify: "-not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled })" },
  "bw-av-off": { did: "turns Microsoft Defender's real-time protection back on", undo: "Windows Security > Virus & threat protection settings", admin: true,
    ps: "Set-MpPreference -DisableRealtimeMonitoring $false", verify: "(Get-MpComputerStatus).RealTimeProtectionEnabled" },
  "bw-av-stale": { did: "downloads Microsoft Defender's latest virus list", undo: "Nothing to undo: it's the same update Windows does every day", admin: true,
    ps: "Update-MpSignature", verify: "((Get-Date) - (Get-MpComputerStatus).AntivirusSignatureLastUpdated).TotalDays -lt 2" },
  "bw-def-behavior": { did: "turns Defender's behavior monitoring back on", undo: "Windows Security > Virus & threat protection settings", admin: true,
    ps: "Set-MpPreference -DisableBehaviorMonitoring $false", verify: "-not (Get-MpPreference).DisableBehaviorMonitoring" },
  "bw-def-cloud": { did: "turns on Defender's cloud-delivered protection, which checks new threats against Microsoft's latest list", undo: "Windows Security > Virus & threat protection settings", admin: true,
    ps: "Set-MpPreference -MAPSReporting Advanced", verify: "(Get-MpPreference).MAPSReporting -ne 0" },
  "bw-def-pua": { did: "has Defender block unwanted apps, such as bundled adware", undo: "Windows Security > App & browser control > Reputation-based protection", admin: true,
    ps: "Set-MpPreference -PUAProtection Enabled", verify: "(Get-MpPreference).PUAProtection -eq 1" },
  "bw-rdp-on": { did: "turns off Remote Desktop, so nobody can connect to this computer with it", undo: "Settings > System > Remote Desktop", admin: true,
    ps: `Set-ItemProperty -Path '${HKLM_TS}' -Name fDenyTSConnections -Value 1 -Type DWord`, verify: `(Get-ItemProperty -Path '${HKLM_TS}').fDenyTSConnections -eq 1` },
  "bw-remote-assistance": { did: "stops this computer accepting Remote Assistance invitations", undo: "Search the Start menu for \"Allow Remote Assistance\"", admin: true,
    ps: `Set-ItemProperty -Path '${HKLM_RA}' -Name fAllowToGetHelp -Value 0 -Type DWord`, verify: `(Get-ItemProperty -Path '${HKLM_RA}').fAllowToGetHelp -eq 0` },
  "bw-smb1": { did: "turns off the old SMB1 file sharing", undo: "Search the Start menu for \"Turn Windows features on or off\"", admin: true, restart: true,
    ps: "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null", verify: "(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State -match 'Disable'" },
  "bw-uac-off": { did: "turns User Account Control back on, so Windows asks before programs make changes", undo: "Search the Start menu for \"User Account Control\"", admin: true, restart: true,
    ps: `Set-ItemProperty -Path '${HKLM_UAC}' -Name EnableLUA -Value 1 -Type DWord`, verify: `(Get-ItemProperty -Path '${HKLM_UAC}').EnableLUA -eq 1` },
  "bw-uac-quiet": { did: "has Windows ask you again before programs make changes, its usual setting", undo: "Search the Start menu for \"User Account Control\"", admin: true,
    ps: `Set-ItemProperty -Path '${HKLM_UAC}' -Name ConsentPromptBehaviorAdmin -Value 5 -Type DWord`, verify: `(Get-ItemProperty -Path '${HKLM_UAC}').ConsentPromptBehaviorAdmin -eq 5` },
  "bw-wake-no-password": { did: "has the computer ask for your password when it wakes up", undo: "Settings > Accounts > Sign-in options", admin: true,
    ps: "powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1; powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1; powercfg /SETACTIVE SCHEME_CURRENT",
    verify: "((powercfg /query SCHEME_CURRENT SUB_NONE CONSOLELOCK) -join ' ') -match 'Current AC Power Setting Index: 0x00000001'" },
  "bw-ad-id": { did: "stops apps using your advertising ID", undo: "Settings > Privacy & security > General", admin: false,
    ps: "New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo' -Name Enabled -Value 0 -Type DWord",
    verify: "(Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo').Enabled -eq 0" },
  "bw-tailored": { did: "stops Microsoft using your diagnostic data to tailor ads and tips", undo: "Settings > Privacy & security > Diagnostics & feedback", admin: false,
    ps: "New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy' -Force | Out-Null; Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy' -Name TailoredExperiencesWithDiagnosticDataEnabled -Value 0 -Type DWord",
    verify: "(Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Privacy').TailoredExperiencesWithDiagnosticDataEnabled -eq 0" },
};

/**
 * What the window can offer for one finding: the page to open, and the change Breakwater can make.
 * Returns { open: { label } | null, fix: { label, did, undo, admin, restart } | null }. The script itself
 * stays in main, so the window never holds anything that runs.
 */
export function waysToFix(f) {
  const o = OPEN_FOR[f?.ruleId];
  const open = typeof o === "function" ? o(f) : o || null;
  const x = FIXES[f?.ruleId];
  return {
    open: open ? { label: `Open ${open.label.replace(/^Open /, "")}` } : null,
    fix: x ? { label: "Fix it for me", did: x.did, undo: x.undo, admin: x.admin, restart: !!x.restart } : null,
  };
}

/** Where the open button goes: { uri } for shell.openExternal, { exe, args } to start, or { veracrypt }. */
export function pageFor(f) {
  const o = OPEN_FOR[f?.ruleId];
  return (typeof o === "function" ? o(f) : o) || null;
}

/** The script that makes one change and checks it took. Exit 0: done. 3: didn't take. 2: Windows refused. */
export function fixScript(ruleId) {
  const x = FIXES[ruleId];
  if (!x) return null;
  return ["$ErrorActionPreference = 'Stop'", `try { ${x.ps} } catch { exit 2 }`, `try { if (-not (${x.verify})) { exit 3 } } catch { exit 3 }`, "exit 0"].join("\n");
}

/**
 * Wraps a change in Windows' own administrator prompt. The change runs in a second PowerShell that
 * Windows starts only if the person says yes; saying no lands in the catch, and nothing changes.
 * Ends with the change's own exit code, or 5 when the person said no in Windows' prompt.
 */
export function elevated(script) {
  const enc = Buffer.from(script, "utf16le").toString("base64");
  return [
    "$ps = Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'",
    "try {",
    `  $p = Start-Process -FilePath $ps -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','${enc}'`,
    "} catch { exit 5 }",
    "exit $p.ExitCode",
  ].join("\n");
}

/** What to tell the person after a fix ran, from the exit code. */
export function fixSaid(code, f) {
  const x = FIXES[f?.ruleId] || {};
  if (code === 0) return `Done. Breakwater ${x.did}.${x.restart ? " It takes effect after you restart the computer." : ""} The next scan will confirm it. To put it back: ${x.undo}.`;
  if (code === 5) return "You said no in Windows' prompt, so nothing changed.";
  if (code === 3) return "Windows didn't keep the change. Something on this computer, such as a work policy or tamper protection, may be holding the old setting. Use the other button to change it in Windows yourself.";
  if (code === 2) return "Windows didn't let Breakwater make the change. Use the other button to change it in Windows yourself.";
  return "Breakwater couldn't tell whether the change worked. The next scan will show it.";
}
